package org.peko.android;

import static org.junit.Assert.*;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.PipedInputStream;
import java.io.PipedOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.Test;

public final class ProfileScriptWireTest {
    private static final long GENERATION = 17;
    private static final byte[] SCRIPT = "function main(c) { return c; }".getBytes(StandardCharsets.UTF_8);
    private static final byte[] CONFIG = "{\"rules\":[]}".getBytes(StandardCharsets.UTF_8);

    @Test public void roundTripRequiresTheCurrentGeneration() throws Exception {
        ByteArrayOutputStream request = new ByteArrayOutputStream();
        DataOutputStream upload = new DataOutputStream(request);
        ProfileScriptWire.writeRequest(upload, GENERATION, SCRIPT, CONFIG);
        ProfileScriptWire.begin(upload);

        ByteArrayOutputStream response = new ByteArrayOutputStream();
        ProfileScriptWire.serve(new ByteArrayInputStream(request.toByteArray()), response, GENERATION, (script, config) -> {
            assertArrayEquals(SCRIPT, script);
            assertArrayEquals(CONFIG, config);
            return config;
        }, () -> {});
        DataInputStream result = new DataInputStream(new ByteArrayInputStream(response.toByteArray()));
        ProfileScriptWire.awaitReady(result, GENERATION);
        ProfileScriptWire.awaitDone(result, GENERATION);
        assertArrayEquals(CONFIG, ProfileScriptWire.readResult(result));
        assertEquals(-1, result.read());

        assertThrows(IOException.class, () -> ProfileScriptWire.serve(
            new ByteArrayInputStream(request.toByteArray()), new ByteArrayOutputStream(),
            GENERATION + 1, (script, config) -> { throw new AssertionError("stale request ran"); }, () -> {}));
        assertThrows(IOException.class, () -> ProfileScriptWire.awaitReady(
            new DataInputStream(new ByteArrayInputStream(response.toByteArray())), GENERATION + 1));
    }

    @Test public void aConnectionWithoutStartCannotEvaluate() throws Exception {
        ByteArrayOutputStream request = new ByteArrayOutputStream();
        ProfileScriptWire.writeRequest(new DataOutputStream(request), GENERATION, SCRIPT, CONFIG);
        ByteArrayOutputStream response = new ByteArrayOutputStream();
        assertThrows(IOException.class, () -> ProfileScriptWire.serve(
            new ByteArrayInputStream(request.toByteArray()), response, GENERATION,
            (script, config) -> { throw new AssertionError("request without start ran"); }, () -> {}));
        DataInputStream reply = new DataInputStream(new ByteArrayInputStream(response.toByteArray()));
        ProfileScriptWire.awaitReady(reply, GENERATION);
        assertEquals(-1, reply.read());
    }

    @Test public void rejectsOutOfRangeFramesBeforeReadingPayload() throws Exception {
        for (int length : new int[]{-1, ProfileScriptWire.MAX_SOURCE_BYTES + 1}) {
            ByteArrayOutputStream request = new ByteArrayOutputStream();
            DataOutputStream malformed = new DataOutputStream(request);
            malformed.writeInt(ProfileScriptWire.REQUEST);
            malformed.writeLong(GENERATION);
            malformed.writeInt(length);
            ByteArrayOutputStream response = new ByteArrayOutputStream();
            assertThrows(IOException.class, () -> ProfileScriptWire.serve(
                new ByteArrayInputStream(request.toByteArray()), response, GENERATION,
                (script, config) -> { throw new AssertionError("oversized request ran"); }, () -> {}));
            assertEquals(0, response.size());
        }

        ByteArrayOutputStream reply = new ByteArrayOutputStream();
        DataOutputStream malformed = new DataOutputStream(reply);
        malformed.writeByte(ProfileScriptWire.CANDIDATE);
        malformed.writeInt(ProfileScriptWire.MAX_CONFIG_BYTES + 1);
        assertThrows(IOException.class, () -> ProfileScriptWire.readResult(
            new DataInputStream(new ByteArrayInputStream(reply.toByteArray()))));
    }

    @Test public void ordinaryRejectionConsumesTerminalEof() throws Exception {
        AtomicInteger eofReads = new AtomicInteger();
        ByteArrayInputStream input = new ByteArrayInputStream(new byte[]{0}) {
            @Override public synchronized int read() {
                int value = super.read();
                if (value == -1) eofReads.incrementAndGet();
                return value;
            }
        };
        assertNull(ProfileScriptWire.readResult(new DataInputStream(input)));
        assertEquals(1, eofReads.get());
    }

    @Test public void nextGenerationCanStartAsSoonAsEitherResultReturns() throws Exception {
        for (boolean valid : new boolean[]{true, false}) {
            ByteArrayOutputStream request = new ByteArrayOutputStream();
            DataOutputStream upload = new DataOutputStream(request);
            ProfileScriptWire.writeRequest(upload, GENERATION, SCRIPT, CONFIG);
            ProfileScriptWire.begin(upload);

            CountDownLatch retiring = new CountDownLatch(1);
            CountDownLatch allowRetirement = new CountDownLatch(1);
            AtomicInteger active = new AtomicInteger((int) GENERATION);
            try (PipedInputStream input = new PipedInputStream();
                 PipedOutputStream output = new PipedOutputStream(input)) {
                FutureTask<Void> serve = new FutureTask<>(() -> {
                    ProfileScriptWire.serve(new ByteArrayInputStream(request.toByteArray()), output,
                        GENERATION, (s, c) -> valid ? c : null, () -> {
                            retiring.countDown();
                            try {
                                assertTrue(allowRetirement.await(5, TimeUnit.SECONDS));
                                assertTrue(active.compareAndSet((int) GENERATION, 0));
                            } catch (InterruptedException stopped) {
                                throw new AssertionError(stopped);
                            }
                        });
                    return null;
                });
                FutureTask<byte[]> receive = new FutureTask<>(() -> {
                    DataInputStream reply = new DataInputStream(input);
                    ProfileScriptWire.awaitReady(reply, GENERATION);
                    ProfileScriptWire.awaitDone(reply, GENERATION);
                    byte[] candidate = ProfileScriptWire.readResult(reply);
                    assertTrue(active.compareAndSet(0, (int) GENERATION + 1));
                    return candidate;
                });
                Thread worker = new Thread(serve);
                Thread owner = new Thread(receive);
                worker.start();
                owner.start();
                try {
                    assertTrue(retiring.await(5, TimeUnit.SECONDS));
                    assertThrows(TimeoutException.class, () -> receive.get(100, TimeUnit.MILLISECONDS));
                    allowRetirement.countDown();
                    byte[] result = receive.get(5, TimeUnit.SECONDS);
                    if (valid) assertArrayEquals(CONFIG, result);
                    else assertNull(result);
                    serve.get(5, TimeUnit.SECONDS);
                } finally {
                    allowRetirement.countDown();
                    worker.join(1_000);
                    owner.join(1_000);
                }
            }
        }
    }

    @Test public void cancellationWaitsForEofAndPreservesAnInterrupt() throws Exception {
        CountDownLatch reading = new CountDownLatch(1);
        CountDownLatch releaseEof = new CountDownLatch(1);
        InputStream oldReply = new InputStream() {
            @Override public int read() throws IOException {
                reading.countDown();
                assertFalse(Thread.currentThread().isInterrupted());
                try {
                    assertTrue(releaseEof.await(5, TimeUnit.SECONDS));
                } catch (InterruptedException interrupted) {
                    throw new java.io.InterruptedIOException();
                }
                return -1;
            }
        };
        FutureTask<Boolean> waitForOld = new FutureTask<>(() -> {
            Thread.currentThread().interrupt();
            return ProfileScriptWire.awaitReplyClose(oldReply, () -> true)
                && Thread.currentThread().isInterrupted();
        });
        Thread cleanup = new Thread(waitForOld);
        cleanup.start();
        try {
            assertTrue(reading.await(5, TimeUnit.SECONDS));
            assertThrows(TimeoutException.class, () -> waitForOld.get(100, TimeUnit.MILLISECONDS));
            releaseEof.countDown();
            assertTrue(waitForOld.get(5, TimeUnit.SECONDS));
        } finally {
            releaseEof.countDown();
            cleanup.join(1_000);
        }

        InputStream unavailable = new InputStream() {
            @Override public int read() throws IOException { throw new IOException("fixture deadline"); }
        };
        AtomicBoolean alive = new AtomicBoolean(true);
        assertFalse(ProfileScriptWire.awaitReplyClose(unavailable, alive::get));
        alive.set(false);
        assertTrue(ProfileScriptWire.awaitReplyClose(unavailable, alive::get));
    }

    @Test public void interruptedEvaluatorStillWaitsForTheWatchdog() throws Exception {
        CountDownLatch terminating = new CountDownLatch(1);
        CountDownLatch releaseWatchdog = new CountDownLatch(1);
        FutureTask<Boolean> request = new FutureTask<>(() -> {
            byte[] candidate = ProfileScriptWire.runBounded((source, config) -> {
                terminating.await();
                Thread.currentThread().interrupt();
                return config;
            }, SCRIPT, CONFIG, () -> {
                terminating.countDown();
                try {
                    releaseWatchdog.await();
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                }
            });
            return candidate == null && Thread.currentThread().isInterrupted();
        });
        Thread caller = new Thread(request);
        caller.start();
        try {
            assertTrue(terminating.await(5, TimeUnit.SECONDS));
            assertThrows(TimeoutException.class, () -> request.get(100, TimeUnit.MILLISECONDS));
            releaseWatchdog.countDown();
            assertTrue(request.get(5, TimeUnit.SECONDS));
        } finally {
            releaseWatchdog.countDown();
            caller.join(1_000);
        }
    }

    @Test public void watchdogSignalsIndependentlyOfBlockedEvaluation() throws Exception {
        CountDownLatch release = new CountDownLatch(1);
        AtomicInteger terminations = new AtomicInteger();
        FutureTask<byte[]> request = new FutureTask<>(() -> ProfileScriptWire.runBounded((s, c) -> {
            release.await();
            return c;
        }, SCRIPT, CONFIG, () -> {
            terminations.incrementAndGet();
            release.countDown();
        }));
        Thread caller = new Thread(request);
        caller.start();
        try {
            assertNull(request.get(5, TimeUnit.SECONDS));
            assertEquals(1, terminations.get());
        } finally {
            release.countDown();
            caller.join(1_000);
        }
    }
}
