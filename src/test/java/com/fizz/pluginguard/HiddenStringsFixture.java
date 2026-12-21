package com.fizz.pluginguard;

/**
 * Test fixture, never loaded by the plugin: compiled by run-tests.sh so ScannerTest can feed real javac bytecode
 * to the scanner. It hides strings the way fractureiser stage 0 did (byte arrays, no text in the class file) and
 * carries an injected-looking "_" + 32 hex method name. It does nothing when run.
 */
final class HiddenStringsFixture {

    private HiddenStringsFixture() {
    }

    static String host() {
        return new String(new byte[] {56, 53, 46, 50, 49, 55, 46, 49, 52, 52, 46, 49, 51, 48});
    }

    static String loader() {
        return new String(new byte[] {106, 97, 118, 97, 46, 110, 101, 116, 46, 85, 82, 76, 67, 108, 97, 115, 115, 76, 111, 97, 100, 101, 114});
    }

    static void _d1385bd3c36f464882460aa4f0484c53() {
    }
}
