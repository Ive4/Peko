package org.peko.android;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.io.OutputStream;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BooleanSupplier;

final class ProfileScriptWire {
    static final int MAX_SOURCE_BYTES = 1024 * 1024;
    static final int MAX_CONFIG_BYTES = 10 * 1024 * 1024;
    static final long EVALUATION_NANOS = TimeUnit.MILLISECONDS.toNanos(100);
    static final int REQUEST = 0x41535131;
    static final int CANDIDATE = 1;

    private static final int READY = 0x41535231;
    private static final int DONE = 0x41534431;
    private static final int START = 1;
    private static final int REJECTED = 0;

    interface Evaluation {
        byte[] run(byte[] source, byte[] config) throws InterruptedException;
    }

    private ProfileScriptWire() {}

    static void writeRequest(DataOutputStream output, long generation, byte[] source, byte[] config)
            throws IOException {
        if (generation <= 0 || source.length > MAX_SOURCE_BYTES || config.length > MAX_CONFIG_BYTES) {
            throw new IOException("Invalid profile script request");
        }
        writeSignal(output, REQUEST, generation);
        writeFrame(output, source);
        writeFrame(output, config);
        output.flush();
    }

    static void awaitReady(DataInputStream input, long generation) throws IOException {
        expectSignal(input, READY, generation);
    }

    static void begin(DataOutputStream output) throws IOException {
        output.writeByte(START);
        output.flush();
    }

    static void awaitDone(DataInputStream input, long generation) throws IOException {
        expectSignal(input, DONE, generation);
    }

    static byte[] readResult(DataInputStream input) throws IOException {
        int status = input.readUnsignedByte();
        byte[] candidate;
        if (status == CANDIDATE) {
            candidate = readFrame(input, MAX_CONFIG_BYTES);
        } else if (status == REJECTED) {
            candidate = null;
        } else {
            throw new IOException("Invalid profile script response");
        }
        if (input.read() != -1) throw new IOException("Invalid profile script response");
        return candidate;
    }

    // The caller supplies a deadline-bound reader. Preserve interrupts until the old request settles.
    static boolean awaitReplyClose(InputStream input, BooleanSupplier workerAlive) {
        boolean interrupted = Thread.interrupted();
        try {
            byte[] discard = new byte[8192];
            while (workerAlive.getAsBoolean()) {
                try {
                    if (input.read(discard) == -1) return true;
                } catch (InterruptedIOException retry) {
                    interrupted = true;
                    Thread.interrupted();
                } catch (IOException unsettled) {
                    return !workerAlive.getAsBoolean();
                }
            }
            return true;
        } finally {
            if (interrupted) Thread.currentThread().interrupt();
        }
    }

    static void serve(InputStream input, OutputStream output, long generation, Evaluation evaluation,
                      Runnable settled) throws IOException, InterruptedException {
        // EOF is the owner's receipt. Retire this generation before closing the reply writer.
        try (OutputStream reply = output) {
            try (InputStream request = input) {
                exchange(request, reply, generation, evaluation);
            } finally {
                settled.run();
            }
        }
    }

    private static void exchange(InputStream input, OutputStream output, long generation,
                                 Evaluation evaluation) throws IOException, InterruptedException {
        DataInputStream request = new DataInputStream(input);
        DataOutputStream reply = new DataOutputStream(output);
        expectSignal(request, REQUEST, generation);
        byte[] source = readFrame(request, MAX_SOURCE_BYTES);
        byte[] config = readFrame(request, MAX_CONFIG_BYTES);
        writeSignal(reply, READY, generation);
        reply.flush();
        if (request.readUnsignedByte() != START) {
            throw new IOException("Invalid profile script start marker");
        }

        byte[] candidate = evaluation.run(source, config);
        writeSignal(reply, DONE, generation);
        reply.flush();
        if (candidate == null || candidate.length > MAX_CONFIG_BYTES) {
            reply.writeByte(REJECTED);
        } else {
            reply.writeByte(CANDIDATE);
            writeFrame(reply, candidate);
        }
        reply.flush();
    }

    static byte[] runBounded(Evaluation evaluation, byte[] source, byte[] config, Runnable terminate)
            throws InterruptedException {
        long deadline = System.nanoTime() + EVALUATION_NANOS;
        CountDownLatch finished = new CountDownLatch(1);
        AtomicBoolean expired = new AtomicBoolean();
        Runnable expire = () -> {
            if (expired.compareAndSet(false, true)) terminate.run();
        };
        Thread watchdog = new Thread(() -> {
            try {
                if (!finished.await(Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS)) {
                    expire.run();
                }
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                expire.run();
            }
        }, "profile-script-deadline");
        watchdog.setDaemon(true);
        watchdog.start();
        try {
            byte[] result = evaluation.run(source, config);
            if (expired.get() || System.nanoTime() - deadline >= 0) {
                expire.run();
                return null;
            }
            return result;
        } finally {
            finished.countDown();
            joinWatchdog(watchdog);
        }
    }

    private static void joinWatchdog(Thread watchdog) {
        boolean interrupted = Thread.interrupted();
        try {
            for (;;) {
                try {
                    watchdog.join();
                    return;
                } catch (InterruptedException retry) {
                    interrupted = true;
                }
            }
        } finally {
            if (interrupted) Thread.currentThread().interrupt();
        }
    }

    private static void writeSignal(DataOutputStream output, int signal, long generation) throws IOException {
        output.writeInt(signal);
        output.writeLong(generation);
    }

    private static void expectSignal(DataInputStream input, int signal, long generation) throws IOException {
        if (generation <= 0 || input.readInt() != signal || input.readLong() != generation) {
            throw new IOException("Invalid profile script worker signal");
        }
    }

    private static void writeFrame(DataOutputStream output, byte[] bytes) throws IOException {
        output.writeInt(bytes.length);
        output.write(bytes);
    }

    private static byte[] readFrame(DataInputStream input, int limit) throws IOException {
        int length = input.readInt();
        if (length < 0 || length > limit) {
            throw new IOException("Profile script frame exceeds its size limit");
        }
        byte[] bytes = new byte[length];
        input.readFully(bytes);
        return bytes;
    }
}
