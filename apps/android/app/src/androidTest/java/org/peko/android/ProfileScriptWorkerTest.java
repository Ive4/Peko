package org.peko.android;

import static org.junit.Assert.*;

import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.os.IBinder;
import android.os.Message;
import android.os.Messenger;
import android.os.ParcelFileDescriptor;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Test;
import org.junit.runner.RunWith;

@RunWith(AndroidJUnit4.class)
public final class ProfileScriptWorkerTest {
    @Test public void isolatedWorkerRoundTripsMoreThanOneBinderTransaction() throws Exception {
        Context context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        char[] fixture = new char[1_100_000];
        Arrays.fill(fixture, 'x');
        String largeField = new String(fixture);
        byte[] config = new JSONObject().put("fixture", largeField)
            .put("rules", new JSONArray())
            .toString().getBytes(StandardCharsets.UTF_8);
        assertTrue(config.length > 1024 * 1024);
        byte[] source = "function main(config) { config.rules = ['MATCH,DIRECT']; return config; }"
            .getBytes(StandardCharsets.UTF_8);

        byte[] candidate = ProfileScriptWorker.evaluate(context, source, config);
        JSONObject result = new JSONObject(new String(candidate, StandardCharsets.UTF_8));
        assertEquals(largeField, result.getString("fixture"));
        assertEquals("MATCH,DIRECT", result.getJSONArray("rules").getString(0));
    }

    @Test public void rejectedScriptDoesNotLeakTextOrPreventTheNextRequest() throws Exception {
        Context context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        byte[] config = "{}".getBytes(StandardCharsets.UTF_8);
        byte[] invalid = "function main(c) { throw Error('private fixture text'); }"
            .getBytes(StandardCharsets.UTF_8);
        byte[] valid = "function main(c) { return null; }".getBytes(StandardCharsets.UTF_8);
        for (int attempt = 0; attempt < 6; attempt++) {
            IOException error = assertThrows(IOException.class,
                () -> ProfileScriptWorker.evaluate(context, invalid, config));
            assertFalse(error.toString().contains("private fixture text"));
            assertArrayEquals(config, ProfileScriptWorker.evaluate(context, valid, config));
            assertArrayEquals(config, ProfileScriptWorker.evaluate(context, valid, config));
        }
    }

    @Test public void cancelledGenerationClosesBeforeTheNextEvaluation() throws Exception {
        Context context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        CountDownLatch connected = new CountDownLatch(1);
        AtomicReference<Messenger> remote = new AtomicReference<>();
        ServiceConnection connection = new ServiceConnection() {
            @Override public void onServiceConnected(ComponentName name, IBinder binder) {
                remote.set(new Messenger(binder));
                connected.countDown();
            }

            @Override public void onServiceDisconnected(ComponentName name) {}
        };
        boolean bound = context.bindService(new Intent(context, ProfileScriptService.class),
            connection, Context.BIND_AUTO_CREATE);
        try {
            assertTrue(bound);
            assertTrue(connected.await(5, TimeUnit.SECONDS));
            Messenger service = remote.get();
            cancelWaitingGeneration(service);
        } finally {
            context.unbindService(connection);
        }

        byte[] config = "{}".getBytes(StandardCharsets.UTF_8);
        byte[] valid = "function main(c) { return c; }".getBytes(StandardCharsets.UTF_8);
        assertArrayEquals(config, ProfileScriptWorker.evaluate(context, valid, config));
    }

    private static void cancelWaitingGeneration(Messenger service) throws Exception {
        long generation = 41;
        ParcelFileDescriptor[] request = ParcelFileDescriptor.createPipe();
        try (ParcelFileDescriptor remoteReader = request[0];
             DataOutputStream source = new DataOutputStream(
                 new ParcelFileDescriptor.AutoCloseOutputStream(request[1]))) {
            ParcelFileDescriptor[] response = ParcelFileDescriptor.createPipe();
            try (ParcelFileDescriptor remoteWriter = response[1];
                 DataInputStream reply = new DataInputStream(
                     new ParcelFileDescriptor.AutoCloseInputStream(response[0]))) {
                Message run = Message.obtain(null, ProfileScriptService.RUN);
                run.getData().putLong(ProfileScriptService.GENERATION, generation);
                run.getData().putParcelable(ProfileScriptService.REQUEST_FD, remoteReader);
                run.getData().putParcelable(ProfileScriptService.REPLY_FD, remoteWriter);
                service.send(run);
                remoteReader.close();
                remoteWriter.close();
                ProfileScriptWire.writeRequest(source, generation,
                    "function main(c) { return c; }".getBytes(StandardCharsets.UTF_8),
                    "{}".getBytes(StandardCharsets.UTF_8));

                CountDownLatch waitingForStart = new CountDownLatch(1);
                FutureTask<Integer> closed = new FutureTask<>(() -> {
                    ProfileScriptWire.awaitReady(reply, generation);
                    waitingForStart.countDown();
                    return reply.read();
                });
                Thread wait = new Thread(closed);
                wait.setDaemon(true);
                wait.start();
                assertTrue(waitingForStart.await(5, TimeUnit.SECONDS));
                Message cancel = Message.obtain(null, ProfileScriptService.CANCEL);
                cancel.getData().putLong(ProfileScriptService.GENERATION, generation);
                service.send(cancel);
                assertEquals(-1, closed.get(5, TimeUnit.SECONDS).intValue());
            }
        }
    }
}
