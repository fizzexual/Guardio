import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.commons.ClassRemapper;
import org.objectweb.asm.commons.Remapper;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Enumeration;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Build step: moves ASM into Guardio's own package, so that the copy in Guardio's jar can never clash with the one the
 * server or a plugin carries. Writes the renamed classes of Guardio and of the given ASM jars into one folder.
 * Run by build.sh: {@code java -cp <asm, asm-commons, asm-tree> tools/Relocate.java <out> <classes> <asm jar>...}
 */
public class Relocate {

    private static final String FROM = "org/objectweb/asm/";
    private static final String TO = "com/fizz/pluginguard/asm/";

    public static void main(String[] args) throws IOException {
        Path out = Path.of(args[0]);
        Path classes = Path.of(args[1]);
        int n = 0;
        try (var walk = Files.walk(classes)) {
            for (Path p : (Iterable<Path>) walk.filter(f -> f.toString().endsWith(".class"))::iterator) {
                write(out, Files.readAllBytes(p));
                n++;
            }
        }
        for (int i = 2; i < args.length; i++) {
            try (ZipFile jar = new ZipFile(args[i])) {
                for (Enumeration<? extends ZipEntry> en = jar.entries(); en.hasMoreElements(); ) {
                    ZipEntry e = en.nextElement();
                    if (!e.getName().startsWith(FROM) || !e.getName().endsWith(".class")) {
                        continue; // module-info and META-INF belong to the jar we do not ship
                    }
                    try (InputStream in = jar.getInputStream(e)) {
                        write(out, in.readAllBytes());
                        n++;
                    }
                }
            }
        }
        System.out.println("relocated " + n + " classes into " + out);
    }

    private static void write(Path out, byte[] bytes) throws IOException {
        ClassReader cr = new ClassReader(bytes);
        ClassWriter cw = new ClassWriter(0);
        cr.accept(new ClassRemapper(cw, new Remapper(org.objectweb.asm.Opcodes.ASM9) {
            @Override
            public String map(String name) {
                return name.startsWith(FROM) ? TO + name.substring(FROM.length()) : name;
            }

            @Override
            public Object mapValue(Object value) {
                // ASM keeps its own package name in string constants too, as the maven shade plugin also handles
                return value instanceof String s && s.startsWith(FROM) ? map(s) : super.mapValue(value);
            }
        }), 0);
        String name = cr.getClassName();
        if (name.startsWith(FROM)) {
            name = TO + name.substring(FROM.length());
        }
        Path target = out.resolve(name + ".class");
        Files.createDirectories(target.getParent());
        Files.write(target, cw.toByteArray());
    }
}
