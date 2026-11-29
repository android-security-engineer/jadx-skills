package com.example.obf;

public class O {
    public String a() { return "secret" + "-" + "token"; }
    public String b(String x) { return x + "-suffix"; }
    public String f(String y) { return a() + b(y); }
    public Class<?> knownReflect() throws Exception { return Class.forName("java.lang.String"); }
    public Class<?> dynamicReflect(String n) throws Exception { return Class.forName(n); }
}
