package com.example.eng;

public abstract class Base {
    public abstract int compute(int x);
    public static int shared(int v) { return v * 2; }
}
