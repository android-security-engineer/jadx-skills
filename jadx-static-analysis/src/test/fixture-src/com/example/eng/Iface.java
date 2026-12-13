package com.example.eng;

public interface Iface {
    int compute(int x);
    default int twice(int y) { return compute(y) * 2; }
}
