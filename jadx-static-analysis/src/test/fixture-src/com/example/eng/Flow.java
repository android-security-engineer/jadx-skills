package com.example.eng;

public class Flow {
    private int field;
    private int[] arr = new int[4];

    public int withBranch(int a, boolean flag) {
        int v;
        if (flag) { v = a + 1; } else { v = a - 1; }
        return v;
    }

    public int withLoop(int n) {
        int sum = 0;
        for (int i = 0; i < n; i++) { sum += i; }
        return sum;
    }

    public int fieldWrite(int w) { this.field = w; return w; }
    public int fieldRead() { return this.field; }

    public int arrayStore(int i, int v) { arr[i] = v; return v; }
    public int arrayLoad(int i) { return arr[i]; }

    public int passesThrough(int x) { return middle(x) + 1; }
    public int middle(int y) { return inner(y) * 2; }
    public int inner(int z) { return z + 5; }

    public String viaInterface(Iface f, int q) { return "x" + f.compute(q); }
    public int viaVirtual(Base b, int q) { return b.compute(q); }

    public int recursive(int depth) {
        if (depth <= 0) { return 0; }
        return recursive(depth - 1) + depth;
    }
}
