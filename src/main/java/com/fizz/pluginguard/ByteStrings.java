package com.fizz.pluginguard;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Recovers strings that a class builds at run time from a byte array, e.g. {@code new String(new byte[]{104, 116,
 * 116, 112})}. fractureiser's stage 0 hid its C2 address, "java.net.URLClassLoader" and "run" this way, so none of
 * them appear as text in the class file and a plain string search walks past them.
 *
 * <p>javac compiles such an array literal to {@code newarray T_BYTE} followed by one
 * {@code dup, <index>, <value>, bastore} group per element. This walks the raw bytecode, finds those runs and
 * rebuilds the bytes. It does not parse the class file, so it can also run on a fragment; a false run only ever
 * produces a short meaningless string.</p>
 */
final class ByteStrings {

    private static final int NEWARRAY = 0xbc;
    private static final int T_BYTE = 8;
    private static final int DUP = 0x59;
    private static final int BASTORE = 0x54;
    private static final int BIPUSH = 0x10;
    private static final int SIPUSH = 0x11;
    private static final int MIN_LEN = 4;
    private static final int MAX_STRINGS = 4096;

    private ByteStrings() {
    }

    static List<String> decode(byte[] code) {
        List<String> out = new ArrayList<>();
        for (int i = 0; i + 1 < code.length && out.size() < MAX_STRINGS; i++) {
            if ((code[i] & 0xff) != NEWARRAY || code[i + 1] != T_BYTE) {
                continue;
            }
            byte[] buf = new byte[256];
            int len = 0;
            int p = i + 2;
            while (p < code.length && (code[p] & 0xff) == DUP) {
                int[] idx = push(code, p + 1);
                if (idx == null) {
                    break;
                }
                int[] val = push(code, idx[1]);
                if (val == null || val[1] >= code.length || (code[val[1]] & 0xff) != BASTORE) {
                    break;
                }
                if (idx[0] >= 0 && idx[0] < 4096) {
                    if (idx[0] >= buf.length) {
                        buf = java.util.Arrays.copyOf(buf, Math.max(buf.length * 2, idx[0] + 1));
                    }
                    buf[idx[0]] = (byte) val[0];
                    len = Math.max(len, idx[0] + 1);
                }
                p = val[1] + 1;
            }
            if (len >= MIN_LEN) {
                out.add(new String(buf, 0, len, StandardCharsets.ISO_8859_1));
            }
            i = Math.max(i, p - 1);
        }
        return out;
    }

    /** Decodes one int push at {@code p}: {value, next position}, or null if it is not a constant push. */
    private static int[] push(byte[] c, int p) {
        if (p >= c.length) {
            return null;
        }
        int op = c[p] & 0xff;
        if (op >= 0x02 && op <= 0x08) {           // iconst_m1 .. iconst_5
            return new int[] {op - 0x03, p + 1};
        }
        if (op == BIPUSH && p + 1 < c.length) {
            return new int[] {c[p + 1], p + 2};
        }
        if (op == SIPUSH && p + 2 < c.length) {
            return new int[] {(short) (((c[p + 1] & 0xff) << 8) | (c[p + 2] & 0xff)), p + 3};
        }
        return null;
    }
}
