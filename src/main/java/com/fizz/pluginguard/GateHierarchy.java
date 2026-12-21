package com.fizz.pluginguard;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.lang.classfile.ClassHierarchyResolver;
import java.lang.constant.ClassDesc;
import java.lang.constant.ConstantDescs;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Enumeration;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Answers "what is this class's superclass, is it an interface" while {@link GateTransformer} rebuilds stack map
 * frames. It reads jar files itself and never asks a class loader: Paper's plugin loader does not show server
 * classes through getResource, and a loader written by a plugin would run plugin code inside the transform, where
 * the JVM does not call transformers for the classes that code loads.
 *
 * <p>A type that cannot be found anywhere (a missing optional dependency) is answered with "a class that extends
 * Object", so it never makes a transform fail.</p>
 */
final class GateHierarchy {

    private final Path root;
    private final Set<Path> serverJars = ConcurrentHashMap.newKeySet();
    private final Set<Path> indexed = ConcurrentHashMap.newKeySet();
    private final Map<String, Path> index = new ConcurrentHashMap<>();
    private boolean walked;

    GateHierarchy(Path serverRoot) {
        this.root = serverRoot;
    }

    /** A jar the server itself loaded a class from. */
    void seen(Path jar) {
        serverJars.add(jar);
    }

    /** @param own the jar or folder the class being rewritten came from; may be null */
    ClassHierarchyResolver resolver(Path own) {
        return ClassHierarchyResolver.defaultResolver()
                .orElse(ClassHierarchyResolver.ofResourceParsing((ClassDesc d) -> open(d, own)))
                .orElse(d -> ClassHierarchyResolver.ClassHierarchyInfo.ofClass(ConstantDescs.CD_Object))
                .cached();
    }

    private InputStream open(ClassDesc type, Path own) {
        String d = type.descriptorString();
        if (d.charAt(0) != 'L') {
            return null;
        }
        String entry = d.substring(1, d.length() - 1) + ".class";
        InputStream in = own == null ? null : read(own, entry);
        if (in != null) {
            return in;
        }
        indexServerJars();
        Path jar = index.get(entry);
        if (jar != null) {
            return read(jar, entry);
        }
        File[] plugins = root.resolve("plugins").toFile().listFiles((dir, n) -> n.endsWith(".jar"));
        if (plugins != null) {
            for (File f : plugins) { // a class of another plugin this one depends on
                in = read(f.toPath(), entry);
                if (in != null) {
                    return in;
                }
            }
        }
        return null;
    }

    private static InputStream read(Path source, String entry) {
        try {
            if (Files.isDirectory(source)) {
                Path f = source.resolve(entry);
                return Files.isRegularFile(f) ? new ByteArrayInputStream(Files.readAllBytes(f)) : null;
            }
            if (!Files.isRegularFile(source)) {
                return null;
            }
            try (ZipFile z = new ZipFile(source.toFile())) {
                ZipEntry e = z.getEntry(entry);
                if (e == null) {
                    return null;
                }
                try (InputStream in = z.getInputStream(e)) {
                    return new ByteArrayInputStream(in.readAllBytes());
                }
            }
        } catch (IOException | RuntimeException e) {
            return null;
        }
    }

    private synchronized void indexServerJars() {
        if (!walked) {
            walked = true;
            for (String dir : List.of("libraries", "versions")) {
                Path d = root.resolve(dir);
                if (Files.isDirectory(d)) {
                    try (Stream<Path> st = Files.walk(d)) {
                        st.filter(p -> p.toString().endsWith(".jar")).sorted().forEach(serverJars::add);
                    } catch (IOException | RuntimeException ignored) {
                        // whatever was found is used
                    }
                }
            }
        }
        for (Path jar : serverJars) {
            if (indexed.add(jar)) {
                try (ZipFile z = new ZipFile(jar.toFile())) {
                    for (Enumeration<? extends ZipEntry> en = z.entries(); en.hasMoreElements(); ) {
                        String n = en.nextElement().getName();
                        if (n.endsWith(".class")) {
                            index.putIfAbsent(n, jar);
                        }
                    }
                } catch (IOException | RuntimeException ignored) {
                    // not a readable jar
                }
            }
        }
    }
}
