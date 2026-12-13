package com.example.obf;

public class Caller {
    private final O o = new O();
    public String one() { return o.a(); }
    public String two() { return o.a(); }
    public String three() { return o.a(); }
    public String withArg() { return o.b("x"); }
}
