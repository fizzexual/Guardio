package com.fizz.pluginguard;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;

/**
 * For the pack owner:
 * <pre>
 * java -cp guardio.jar com.fizz.pluginguard.RulePackTool keygen &lt;dir&gt;
 * java -cp guardio.jar com.fizz.pluginguard.RulePackTool sign &lt;privkey&gt; &lt;file&gt;
 * </pre>
 * {@code keygen} writes {@code rulepack-signing.key} (private, Base64 PKCS#8) and {@code rulepack-public.key}
 * into the directory and prints only the public key. It will not overwrite an existing key. {@code sign} writes
 * {@code <file>.sig} (Base64) and checks it against the public key built into this jar.
 */
public final class RulePackTool {

    private RulePackTool() {
    }

    public static void main(String[] args) throws Exception {
        if (args.length == 2 && args[0].equals("keygen")) {
            keygen(new File(args[1]));
        } else if (args.length == 3 && args[0].equals("sign")) {
            sign(new File(args[1]), new File(args[2]));
        } else {
            System.err.println("usage: RulePackTool keygen <dir> | sign <privkey-file> <pack-file>");
            System.exit(2);
        }
    }

    static void keygen(File dir) throws Exception {
        File priv = new File(dir, "rulepack-signing.key");
        File pub = new File(dir, "rulepack-public.key");
        if (priv.exists() || pub.exists()) {
            System.err.println("refusing to overwrite an existing key in " + dir);
            System.exit(1);
        }
        dir.mkdirs();
        KeyPair kp = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        String pubB64 = Base64.getEncoder().encodeToString(kp.getPublic().getEncoded());
        Files.writeString(priv.toPath(), Base64.getEncoder().encodeToString(kp.getPrivate().getEncoded()) + "\n",
                StandardOpenOption.CREATE_NEW);
        try {
            Files.setPosixFilePermissions(priv.toPath(), PosixFilePermissions.fromString("rw-------"));
        } catch (UnsupportedOperationException ignored) {
            // not a POSIX file system (Windows): the folder's own ACL applies
        }
        Files.writeString(pub.toPath(), pubB64 + "\n", StandardOpenOption.CREATE_NEW);
        System.out.println("private key written to " + priv + " (keep it outside every repository, never share it)");
        System.out.println("public key (put it in RulePack.PUBLIC_KEY_B64):");
        System.out.println(pubB64);
    }

    static void sign(File privFile, File pack) throws Exception {
        byte[] der = Base64.getMimeDecoder().decode(Files.readString(privFile.toPath(), StandardCharsets.US_ASCII).strip());
        PrivateKey key = KeyFactory.getInstance("Ed25519").generatePrivate(new PKCS8EncodedKeySpec(der));
        byte[] data = Files.readAllBytes(pack.toPath());
        Signature s = Signature.getInstance("Ed25519");
        s.initSign(key);
        s.update(data);
        byte[] sigB64 = (Base64.getEncoder().encodeToString(s.sign()) + "\n").getBytes(StandardCharsets.US_ASCII);
        File out = new File(pack.getPath() + ".sig");
        Files.write(out.toPath(), sigB64);
        try {
            RulePack p = RulePack.parse(data);
            System.out.println("pack version " + p.version + ", " + p.ruleCount() + " rules, " + p.skipped + " skipped line(s)");
        } catch (IllegalArgumentException ex) {
            System.err.println("WARNING: the pack does not parse: " + ex.getMessage() + " - servers will refuse it");
        }
        if (RulePack.verify(data, sigB64, RulePack.embeddedKey())) {
            System.out.println("signed: " + out + " (verifies against the key built into this jar)");
        } else {
            System.err.println("WARNING: " + out + " does NOT verify against the key built into this jar - "
                    + "servers would refuse it. Wrong private key?");
            System.exit(1);
        }
    }
}
