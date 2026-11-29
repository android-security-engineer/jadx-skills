package com.example.jni;

public class Signer {
    static { System.loadLibrary("security"); }

    public native String sign(String data, byte[] key);

    public String wrapper(String payload, byte[] k) {
        return sign(payload + "|v1", k);
    }

    public int useReturn(String p, byte[] k) {
        String s = sign(p, k);
        return s == null ? -1 : s.length();
    }
}
