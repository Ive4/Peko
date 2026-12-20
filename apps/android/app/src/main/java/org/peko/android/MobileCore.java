package org.peko.android;

import java.io.IOException;

final class MobileCore {
    static { System.loadLibrary("peko_mobile"); }

    private MobileCore() {}

    interface Protector {
        boolean protect(int fd);
    }

    interface ConnectionOwner {
        int owner(int protocol, String source, int sourcePort, String destination, int destinationPort) throws Exception;
        int packageUID(String packageName);
    }

    static void apply(String home, String config, String systemDns) throws IOException {
        check(nativeApply(home, config, systemDns));
    }

    static void startTun(int fd, boolean ipv6) throws IOException {
        check(nativeStartTun(fd, ipv6));
    }

    static void stopTun() throws IOException {
        check(nativeStopTun());
    }

    static void setProtector(Protector protector) {
        if (!nativeSetProtector(protector)) throw new IllegalStateException("Register VPN socket protector");
    }

    static void setConnectionOwner(ConnectionOwner owner) {
        if (!nativeSetConnectionOwner(owner)) throw new IllegalStateException("Register VPN connection owner");
    }

    private static void check(String error) throws IOException {
        if (error == null) throw new IOException("Meow-rs JNI call failed");
        if (!error.isEmpty()) throw new IOException(error);
    }

    static String routePlan(String config, boolean ipv6) throws IOException {
        String response = nativeRoutePlan(config, ipv6);
        if (response == null) throw new IOException("Route plan JNI call failed");
        try {
            org.json.JSONObject json = new org.json.JSONObject(response);
            if (json.has("error")) throw new IOException(json.getString("error"));
            return json.getString("plan");
        } catch (org.json.JSONException error) {
            throw new IOException("Invalid route plan response", error);
        }
    }

    static native boolean ready();
    static native String socketDiagnostics();
    static native String applicationRoutingDiagnostics();
    static native String notificationStatus();
    static native void updateSystemDns(String servers);
    private static native String nativeRoutePlan(String config, boolean ipv6);
    private static native String nativeApply(String home, String config, String systemDns);
    private static native String nativeStartTun(int fd, boolean ipv6);
    private static native String nativeStopTun();
    private static native boolean nativeSetProtector(Protector protector);
    private static native boolean nativeSetConnectionOwner(ConnectionOwner owner);
}
