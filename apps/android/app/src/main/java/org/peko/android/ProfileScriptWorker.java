package org.peko.android;

import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.os.Bundle;
import android.os.IBinder;
import android.os.Looper;
import android.os.Message;
import android.os.Messenger;
import android.os.ParcelFileDescriptor;
import android.os.RemoteException;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructPollfd;
import java.io.Closeable;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.FileDescriptor;
import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.io.OutputStream;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Semaphore;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;

final class ProfileScriptWorker {
    private static final int ATOMIC_PIPE_BYTES = 512;
    private static final long TRANSFER_NANOS = TimeUnit.SECONDS.toNanos(5);
    private static final Semaphore REQUEST_SLOT = new Semaphore(1, true);
    // Accessed only while holding REQUEST_SLOT.
    private static PendingReply pending;

    private ProfileScriptWorker() {}

    // The calling host must own the approved source and invoke this off its UI thread.
    static byte[] evaluate(Context context, byte[] source, byte[] config)
            throws IOException, InterruptedException {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            throw new IOException("Profile script evaluation must run off the main thread");
        }
        if (source.length > ProfileScriptWire.MAX_SOURCE_BYTES
                || config.length > ProfileScriptWire.MAX_CONFIG_BYTES) {
            throw new IOException("Profile script request exceeds its size limit");
        }
        if (!REQUEST_SLOT.tryAcquire(TRANSFER_NANOS, TimeUnit.NANOSECONDS)) {
            throw new IOException("Profile script worker is busy");
        }
        try {
            if (!settlePending()) throw new IOException("Previous profile script worker is still stopping");
            return evaluateNext(context.getApplicationContext(), source, config);
        } finally {
            REQUEST_SLOT.release();
        }
    }

    private static byte[] evaluateNext(Context context, byte[] source, byte[] config)
            throws IOException, InterruptedException {
        try (Pipe upload = new Pipe(); Pipe download = new Pipe(); Binding binding = new Binding(context)) {
            long generation = ThreadLocalRandom.current().nextLong(1, Long.MAX_VALUE);
            long transferDeadline = System.nanoTime() + TRANSFER_NANOS;
            Messenger service = binding.await(transferDeadline);
            boolean submitted = false;
            boolean completed = false;
            try {
                sendRequest(service, generation, upload.reader, download.writer);
                submitted = true;
                upload.closeReader();
                download.closeWriter();
                Endpoint outgoing = new Endpoint(upload.writer.getFileDescriptor(), OsConstants.POLLOUT);
                Endpoint incoming = new Endpoint(download.reader.getFileDescriptor(), OsConstants.POLLIN);
                DataOutputStream request = new DataOutputStream(outgoing.output());
                DataInputStream reply = new DataInputStream(incoming.input());
                outgoing.deadline = transferDeadline;
                incoming.deadline = transferDeadline;
                ProfileScriptWire.writeRequest(request, generation, source, config);
                ProfileScriptWire.awaitReady(reply, generation);

                long executionDeadline = System.nanoTime() + ProfileScriptWire.EVALUATION_NANOS;
                outgoing.deadline = executionDeadline;
                incoming.deadline = executionDeadline;
                ProfileScriptWire.begin(request);
                ProfileScriptWire.awaitDone(reply, generation);
                if (System.nanoTime() - executionDeadline >= 0) {
                    throw new IOException("Profile script exceeded its execution deadline");
                }

                incoming.deadline = System.nanoTime() + TRANSFER_NANOS;
                byte[] candidate = ProfileScriptWire.readResult(reply);
                completed = true;
                if (candidate == null) {
                    throw new IOException("Profile script did not return a valid configuration");
                }
                return candidate;
            } finally {
                if (submitted && !completed) retire(service, generation, upload, download);
            }
        }
    }

    private static void retire(Messenger service, long generation, Pipe upload, Pipe download) {
        cancel(service, generation);
        closeQuietly(upload);
        closeQuietly(download.takeWriter());
        pending = new PendingReply(service.getBinder(), download.takeReader());
        settlePending();
    }

    private static boolean settlePending() {
        if (pending == null) return true;
        Endpoint reader = new Endpoint(pending.reader.getFileDescriptor(), OsConstants.POLLIN);
        reader.deadline = System.nanoTime() + TRANSFER_NANOS;
        if (!ProfileScriptWire.awaitReplyClose(reader.input(), pending.binder::isBinderAlive)) {
            return false;
        }
        closeQuietly(pending.reader);
        pending = null;
        return true;
    }

    private static void closeQuietly(Closeable resource) {
        if (resource == null) return;
        try { resource.close(); } catch (IOException alreadyClosed) {}
    }

    private static final class PendingReply {
        final IBinder binder;
        final ParcelFileDescriptor reader;

        PendingReply(IBinder binder, ParcelFileDescriptor reader) {
            this.binder = binder;
            this.reader = reader;
        }
    }

    private static void sendRequest(Messenger service, long generation, ParcelFileDescriptor input,
                                    ParcelFileDescriptor output) throws IOException {
        Message message = message(ProfileScriptService.RUN, generation);
        message.getData().putParcelable(ProfileScriptService.REQUEST_FD, input);
        message.getData().putParcelable(ProfileScriptService.REPLY_FD, output);
        try {
            service.send(message);
        } catch (RemoteException dead) {
            throw new IOException("Profile script worker is unavailable");
        }
    }

    private static void cancel(Messenger service, long generation) {
        try {
            service.send(message(ProfileScriptService.CANCEL, generation));
        } catch (RemoteException closed) {
            // A dead process can no longer be running this generation.
        }
    }

    private static Message message(int operation, long generation) {
        Bundle arguments = new Bundle();
        arguments.putLong(ProfileScriptService.GENERATION, generation);
        Message message = Message.obtain(null, operation);
        message.setData(arguments);
        return message;
    }

    private static final class Binding implements ServiceConnection, AutoCloseable {
        private final Context context;
        private final CountDownLatch connected = new CountDownLatch(1);
        private volatile Messenger service;

        Binding(Context context) throws IOException {
            this.context = context;
            if (!context.bindService(new Intent(context, ProfileScriptService.class),
                    this, Context.BIND_AUTO_CREATE)) {
                context.unbindService(this);
                throw new IOException("Profile script worker is unavailable");
            }
        }

        @Override public void onServiceConnected(ComponentName name, IBinder binder) {
            service = new Messenger(binder);
            connected.countDown();
        }

        @Override public void onServiceDisconnected(ComponentName name) {
            service = null;
            connected.countDown();
        }

        Messenger await(long deadline) throws IOException, InterruptedException {
            if (!connected.await(Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS)) {
                throw new IOException("Profile script worker did not connect");
            }
            Messenger remote = service;
            if (remote == null) throw new IOException("Profile script worker is unavailable");
            return remote;
        }

        @Override public void close() {
            context.unbindService(this);
        }
    }

    private static final class Pipe implements Closeable {
        private ParcelFileDescriptor reader;
        private ParcelFileDescriptor writer;

        Pipe() throws IOException {
            ParcelFileDescriptor[] ends = ParcelFileDescriptor.createPipe();
            reader = ends[0];
            writer = ends[1];
        }

        ParcelFileDescriptor takeReader() {
            ParcelFileDescriptor endpoint = reader;
            reader = null;
            return endpoint;
        }

        ParcelFileDescriptor takeWriter() {
            ParcelFileDescriptor endpoint = writer;
            writer = null;
            return endpoint;
        }

        void closeReader() throws IOException {
            ParcelFileDescriptor endpoint = takeReader();
            if (endpoint != null) endpoint.close();
        }

        void closeWriter() throws IOException {
            ParcelFileDescriptor endpoint = takeWriter();
            if (endpoint != null) endpoint.close();
        }

        @Override public void close() throws IOException {
            try { closeReader(); } finally { closeWriter(); }
        }
    }

    private static final class Endpoint {
        private final FileDescriptor descriptor;
        private final int direction;
        private final StructPollfd[] poll = {new StructPollfd()};
        long deadline;

        Endpoint(FileDescriptor descriptor, int direction) {
            this.descriptor = descriptor;
            this.direction = direction;
            poll[0].fd = descriptor;
            poll[0].events = (short) direction;

        }

        private int transfer(byte[] bytes, int offset, int length) throws IOException {
            if (length == 0) return 0;
            for (;;) {
                if (Thread.currentThread().isInterrupted()) {
                    throw new InterruptedIOException("Profile script request was interrupted");
                }
                long remaining = deadline - System.nanoTime();
                if (remaining <= 0) throw new IOException("Profile script pipe timed out");
                try {
                    int millis = (int) (TimeUnit.NANOSECONDS.toMillis(remaining) + 1);
                    if (Os.poll(poll, millis) == 0) continue;
                    if (System.nanoTime() - deadline >= 0) {
                        throw new IOException("Profile script pipe timed out");
                    }
                    if (direction == OsConstants.POLLOUT) {
                        // Each endpoint has one writer. Keep writes within the atomic pipe limit.
                        return Os.write(descriptor, bytes, offset, Math.min(length, ATOMIC_PIPE_BYTES));
                    }
                    int read = Os.read(descriptor, bytes, offset, length);
                    return read == 0 ? -1 : read;
                } catch (ErrnoException error) {
                    if (error.errno != OsConstants.EINTR && error.errno != OsConstants.EAGAIN) {
                        throw new IOException("Profile script pipe failed", error);
                    }
                }
            }
        }

        InputStream input() {
            return new InputStream() {
                @Override public int read() throws IOException {
                    byte[] one = new byte[1];
                    return read(one, 0, 1) == 1 ? one[0] & 0xff : -1;
                }

                @Override public int read(byte[] bytes, int offset, int length) throws IOException {
                    return transfer(bytes, offset, length);
                }
            };
        }

        OutputStream output() {
            return new OutputStream() {
                @Override public void write(int value) throws IOException {
                    write(new byte[]{(byte) value}, 0, 1);
                }

                @Override public void write(byte[] bytes, int offset, int count) throws IOException {
                    while (count > 0) {
                        int written = transfer(bytes, offset, count);
                        if (written <= 0) throw new IOException("Profile script pipe was closed");
                        offset += written;
                        count -= written;
                    }
                }
            };
        }
    }
}
