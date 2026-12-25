package com.ragnar.rocket;

final class Native {
    static { System.loadLibrary("rocket"); }
    static native void begin();
    static native byte[] start(byte[] config);
    static native byte[] attach(int fd);
    static native byte[] stats();
    static native boolean ping(int session);
    static native boolean autoPing(boolean enabled);
    static native long pingProfile(byte[] config);
    static native byte[] importProfiles(byte[] config);
    static native byte[] exportProfile(byte[] config);
    static native void cancel();
    static native void end();
}
