# Guardio 🌱

**A multi‑context integrity‑enforcement and malware‑remediation engine for Paper‑family Minecraft servers (1.21+).**
Guardio operates as a single self‑contained artifact exposing **three JVM entry points** — a process‑supervising
**launcher** (`Main-Class`), a pre‑load **instrumentation agent** (`Premain-Class`/`Agent-Class`), and an
in‑process **Bukkit plugin** — and applies a **four‑layer detection pipeline** over a **content‑addressable,
path‑mirrored trust store** to detect, quarantine, restore, and autonomously re‑provision tampered or
weaponized JAR artifacts across the entire server tree.

## About

Guardio is a server-side security tool for owners of Paper and Purpur 1.21 Minecraft servers who worry about infected or cracked plugin jars. It checks every jar against a trusted baseline at three points (before the server JVM starts, before plugins load, and while the server runs) and restores clean copies when a jar changes. Status: a working v1.0.0 Maven build with a test harness; it protects a clean baseline and is not a host-level antivirus, so an already compromised machine still needs cleaning first.

---

## 1. Threat model

Guardio is engineered against self‑propagating JAR‑infector malware of the **`pluginstatstrack`** class — a
polymorphic loader observed injecting **≈154 classes per host artifact**, comprising a shaded
`javassist/orgs/…` namespace (relocated `org.java_websocket` + `slf4j`), a `javassist/ws/…` WebSocket C2 client
(`mc.pluginstatstrack.xyz:5050/ws`), an egress‑profiling probe (`checkip.amazonaws.com`), a runtime class
stager built on `java.lang.invoke.MethodHandles$Lookup#defineClass`, and a manifest‑injected `…L10` bootstrap
that re‑enters the payload on every classload. Propagation vector: trojanized loaders (`ULoader`, JNIC
native‑obfuscated) and cracked premium artifacts. The infector is **path‑agnostic and re‑entrant**, which
defeats single‑point AV scanning and mandates a **whole‑tree, every‑boot, pre‑execution** enforcement model.

---

## 2. Execution topology

```
                       ┌─────────────────────────── guardio-v1.0.0.jar ───────────────────────────┐
  java -jar  ─────────▶│ (1) LAUNCHER  Main-Class            process supervisor, T0 enforcement     │
                       │      • resolves server-root from CodeSource (cwd-independent)              │
                       │      • whole-tree scan/heal BEFORE the server JVM exists                   │
                       │      • server-jar re-provisioning (official upstream, SHA-verified)        │
                       │      • forks the server, forwarding host JVM args (RuntimeMXBean)          │
                       │              │                                                             │
                       │              ▼  spawns child JVM  (-javaagent:self -Dguardio.launcher)     │
                       │ (2) AGENT  premain()                T1 enforcement, pre-classload          │
                       │      • runs before any plugin/library is loaded; jars unlocked             │
                       │      • map-then-load reconciliation against the trust store                │
                       │              │                                                             │
                       │              ▼  Bukkit bootstrap                                            │
                       │ (3) PLUGIN  onLoad/onEnable         T2 enforcement, runtime + control plane │
                       │      • runtime re-scan, scheduler-driven periodic sweeps                   │
                       │      • remediation staging (locked-jar swap via shutdown hook)             │
                       │      • Modrinth/trusted re-provisioning, /guardio control surface          │
                       └────────────────────────────────────────────────────────────────────────────┘
```

A boot is guarded at **three temporal checkpoints** (T0 pre‑JVM, T1 pre‑classload, T2 runtime). The launcher
selects an in‑process `URLClassLoader` re‑entry **or** a forked child JVM by introspecting the server jar's
`Main-Class` against a bootstrap‑signature set (`io.papermc.paperclip.Main`, `org.bukkit.craftbukkit.*`,
`net.minecraft.bundler.Main`, Fabric/launchwrapper) — paperclip‑class bootstraps are isolation‑incompatible
with child‑classloader hosting and are therefore forked, with host `-Xmx`/GC flags forwarded verbatim.

---

## 3. Detection pipeline (four layers)

| # | Layer | Mechanism | Authority | Cost |
|---|-------|-----------|-----------|------|
| L1 | **Integrity** | SHA‑256 of each artifact vs the path‑keyed trust‑store baseline | deterministic | O(bytes), hash‑cached |
| L2 | **Signature (IOC)** | ZIP entry‑name fragments + ISO‑8859‑1 content‑byte scan of `.class` members (≤3 MiB/class, ≤10 reasons) | malware‑specific only | O(entries) |
| L3 | **Threat‑intel feed** | membership test of artifact SHA‑256 against a remote, cached known‑malware hash set | **authoritative — overrides trust** | O(1) |
| L4 | **Heuristic (report‑only)** | constant‑pool token analysis: `MethodHandles.defineClass` ∧ `{URLClassLoader│URL.openStream}` ∧ `{Runtime.exec│ProcessBuilder}`; emits on ≥2 categories or the define‑class∧remote‑fetch dyad | advisory — **never auto‑quarantines** | O(bytes), plugins‑scope only |

L2 signatures are deliberately constrained to strings/paths **absent from legitimate libraries** (verified
against a 118‑artifact Paper dependency set with a 0‑false‑positive result) to eliminate collateral
quarantine. L3 is authoritative: a feed hash match **supersedes a prior trust mapping**, closing the
"trusted‑then‑later‑classified" window. L4 is strictly advisory to preserve a zero‑false‑quarantine guarantee.

---

## 4. Trust store & reconciliation (map‑then‑load)

The trust store is a **path‑mirrored, content‑verified vault** keyed by artifact path relative to server‑root.
Reconciliation is a three‑way state machine evaluated per artifact at every checkpoint:

```
UNMAPPED  ──(L2∧¬whitelist ∨ L3)──▶ QUARANTINE ──▶ re-provision (vault│trusted│Modrinth)
UNMAPPED  ──(clean)──────────────▶ MAP (baseline)        + L4 advisory emit
MAPPED    ──(SHA match)──────────▶ ADMIT (no-op)
MAPPED    ──(SHA divergence)─────▶ QUARANTINE ──▶ restore vault copy
```

At T1 (agent) all targets except the running `-jar` are unlocked and swapped atomically (`Files.move`); at T2
(plugin) live artifacts are file‑locked, so remediation is **staged and committed in a JVM shutdown hook**,
yielding a clean *next* boot. The server jar is re‑provisioned only by the launcher (T0), where it is not yet
the running image.

---

## 5. Autonomous re‑provisioning

Quarantined artifacts with no vault baseline are re‑provisioned through a **two‑source, dual‑verification**
pipeline: (a) operator‑curated `guardio/trusted/` backups (premium artifacts with no free distribution), then
(b) Modrinth API v2 resolution by loader+game‑version, with **SHA‑512 upstream verification AND a full
re‑scan** of the candidate before installation. The server jar is re‑provisioned from the official upstream
(Purpur/Paper distribution API). Provisioning is non‑destructive and idempotent; every installed artifact is
re‑baselined into the vault.

---

## 6. Clean reload subsystem

`/guardio reload <plugin>` performs a **deterministic teardown** of all Bukkit‑tracked registration surfaces —
`HandlerList` listeners, scheduler tasks, `ServicesManager` providers, plugin‑messaging channels, and the
`CommandMap` `knownCommands` projection — **prior to** disable, eliminating the double‑registration class of
defects endemic to naïve disable/enable cycles. Classloader disposal (`URLClassLoader#close` + back‑reference
nulling) releases the artifact handle and admits GC. Re‑entry uses Paper's runtime loader
(`PaperPluginManagerImpl.instanceManager#loadPlugin(Path)`) — the Bukkit‑interface `loadPlugin(File)` routes
through provider storage and fails at runtime. Dependents are dependency‑graph‑resolved and warned;
`paper-plugin.yml` bootstrap plugins (and hybrids that ship one) are refused (incompatible with runtime
re‑entry). **Caveat:** a reloaded plugin's *commands* are re‑registered best‑effort, but on Paper 1.21+ the
legacy command may remain in Brigadier's dispatcher until a full restart — use the namespaced `/plugin:cmd`
form in the interim, or restart to fully re‑bind. Listeners/tasks/services/channels re‑bind cleanly regardless.

---

## 7. Operational characteristics

- **Single artifact**, three manifest entry points; **zero runtime dependencies** beyond the JDK (Gson is
  `provided` by the platform; the launcher/agent paths are pure JDK).
- **Checkpoint coverage:** T0 (pre‑JVM) ∪ T1 (pre‑classload) ∪ T2 (runtime) — an artifact is evaluated up to 3×.
- **Verified reference deployment:** Purpur 1.21.11 / JDK 21, 122–129‑artifact baseline, `Done` in 15–23 s,
  graceful‑stop and clean‑reload validated, **0 exceptions**.
- **Marker‑based posture introspection:** `guardio.launcher` / `guardio.agent` system properties expose live
  protection state to `/guardio version` and (roadmap) `/guardio doctor`.
- **Alerting:** Discord webhook (embed or plain, role‑mention, per‑event gating), inheriting the launcher
  webhook when unset; fully externalized, recolorable/translatable message catalog (`messages.yml`).

---

## 8. Deployment

Place `guardio-v1.0.0.jar` in the server root; the real server jar in root or `guardio/serverjar/`.
- **Double‑click** the jar (a console is spawned), or **`java -Xmx4G -jar guardio-v1.0.0.jar`**, or point any
  panel's startup jar at it. First boot provisions `guardio/` (config + vault), relocates the server jar into
  `guardio/serverjar/`, syncs an in‑server plugin copy, scans/heals, then forks + supervises the server.
- **Agent‑only** (no launcher): `java -javaagent:guardio-v1.0.0.jar -jar guardio/serverjar/<server>.jar nogui`.

**Control surface** (`/guardio`, alias `/guard`, perm `guardio.admin`, tab‑completed):
`scan · status · version · trust [all|<jar>] · restore <jar> · allow <jar> · heal · reload <plugin>`.

**Configuration:** `guardio/config.yml` (sectioned: `general · scanning · response · heal · threat-feed ·
discord · signatures`), `guardio/messages.yml` (i18n), `guardio/guardio.properties` (launcher), `guardio/sources.yml`
(provisioning overrides), `guardio/trusted/` (operator backups).

---

## 9. Boundary conditions (honest limits)

**Developer mode.** Operators who compile their own plugins set `dev-plugins=NameA,NameB` in
`guardio/guardio.properties` (jar‑name fragments). A change to a matching jar is **re‑baselined** (the vault is
updated to the new build) instead of being quarantined or reverted — so a developer can iterate while Guardio
stays fully armed against everything else. The malware layers (signature, threat‑feed) still gate it: a
dev‑plugin that actually trips one is still quarantined. Only list jars you build yourself.

Guardio enforces integrity of the **server tree**; it is **not** a host‑level EDR. OS‑resident persistence,
exfiltrated credentials, or a trojanized OS/JRE are out of scope — a compromised host requires OS remediation
and credential rotation independent of Guardio. Premium artifacts without a free distribution channel cannot be
auto‑provisioned and are flagged for manual reinstatement (or served from `guardio/trusted/`). The heuristic
layer is advisory by design and must not be interpreted as a definitive verdict.

---

## 10. Test harness

`test-harness/` builds **GuardioTester** — a non‑malicious instrumentation plugin that emits inert decoy
artifacts (Base64‑encoded markers, so the harness itself is not flagged) exercising L1–L4, quarantine/restore,
threat‑feed‑by‑hash, and reload idempotency via `/gtest {signature│heuristic│feedtest│tamper│id│clean}`.

## 11. Self‑hardening & build
- **Self‑integrity (anti‑injection).** The launcher and the pre‑load agent record Guardio's own jar SHA‑256 on
  the first clean run (`guardio/guardio.self`) and verify it on every boot — *before* the plugin loads. If the
  infector injects classes into Guardio's own jar, the bytes change and `self-protect=refuse` aborts startup
  (exit 3) with an alert. **Honest scope:** this stops the *automated* malware (it won't re‑baseline Guardio's
  record); a *targeted human* who controls the box can patch the check out — no self‑check can defeat that.
- **Obfuscation.** `mvn package -Prelease` runs ProGuard to rename all internal classes and strip debug info
  (deters decompilation / cracking) while keeping the entry points so it still loads. Plain `mvn package` stays
  readable for development. Obfuscation is *deterrence*, not invincibility.
- **Build:** `mvn package` → readable dev jar; `mvn package -Prelease` → the shippable obfuscated jar.

## Paper 26.3 build

`./build-26.3.sh <paper 26.3 server folder>` (Git Bash, Java 25, no Maven) builds `out/guardio-v1.0.0-mc26.3.jar`
(api-version 26.3) and `out/GuardioTester-mc26.3.jar` against a local Paper 26.3 install that has run once. These are
the readable builds; the ProGuard release profile is Maven-only. Fixes made while testing on 26.3 (they apply to 1.21 too):
- `/guardio reload <plugin>`: the plain command stayed bound to the old, disabled instance; commands are now removed by
  label and the command tree is re-synced.
- A normal `stop` dropped the staged quarantine/restore (the shutdown hook was removed in onDisable); it now runs.
- `/guardio trust` and `/guardio allow` now cancel a fix staged for that jar, so a trusted rebuild is not reverted.

## Runtime behaviour gate (Paper 26.3 build)

Signatures only catch malware someone has already seen. The gate watches what plugin code **does**. The pre-load
agent registers a class transformer that rewrites every class loaded from a jar under `plugins/` (including
`plugins/.paper-remapped/`; Guardio's own jar, matched by SHA-256, is left alone). Before each of these calls the
rewritten code asks the gate, which allows it, logs it, or throws `SecurityException`:

| action (`runtime-allow` token) | calls watched | default |
|---|---|---|
| `exec` | `Runtime.exec`, `ProcessBuilder.start/startPipeline`, `Runtime::exec` style method references | block |
| `network-classloader` | `new URLClassLoader` / `URLClassLoader.newInstance` with a non-local URL (http, https, UNC share) | block |
| `define-class` | `ClassLoader.defineClass`, `Lookup.defineClass/defineHiddenClass` | block |
| `native-load` | `System.load/loadLibrary`, `Runtime.load/loadLibrary`, foreign-function `Linker.nativeLinker`, `SymbolLookup.libraryLookup` | block |
| `dropped-code-load` | loading (URLClassLoader on a file URL, `System.load`) a file that plugin code wrote earlier in this server run | block |
| `jar-write` | writing, moving over, copying over, deleting a `*.jar`, `.bat/.cmd/.sh/.ps1/.vbs/.exe` anywhere under the server folder; opening another plugin's jar as a zip file system | block |
| `guardio-write` | any write or delete under `guardio/` | block |
| `guardio-command` | dispatching/chatting/executing `guardio`, `pluginguard` or their plugin.yml aliases; disabling Guardio; calling or reflecting on `com.fizz.pluginguard.*` | block |
| `attach-agent`, `load-plugin` | `VirtualMachine.attach`; `PluginManager.loadPlugin(s)` | block |

**Defaults for a plugin's own data folder** (the folder is `plugins/<name>`, where `<name>` is the `name:` in the jar's
`plugin.yml` / `paper-plugin.yml`, or the jar file name without `.jar` if there is none). Library downloaders (LuckPerms,
libby-style loaders) write jars there and load them, so that is logged, not blocked:

| what plugin X does | result in block mode |
|---|---|
| writes a jar or script inside `plugins/<X>/...` | SEEN `jar-write-own-folder`, the write goes ahead |
| loads (file URLClassLoader / `System.load`) a file it wrote into `plugins/<X>/...` | SEEN `dropped-code-load-own-folder`, goes ahead (`System.load` still needs `native-load`) |
| writes a jar to `plugins/` top level, `plugins/<other plugin>/...`, the server root, `libraries/`, a launch script outside its own folder | BLOCKED `jar-write` |
| writes to `guardio/` | BLOCKED `guardio-write` |
| loads a file it wrote anywhere else | BLOCKED `dropped-code-load` |
| escapes its folder with `..` or a look-alike name (`plugins/XTwo`); a symlinked folder has no own folder (symlink case untested here) | BLOCKED, the canonical path is what counts |
| is named `update` or `.paper-remapped` | no own folder (Paper installs jars from `plugins/update/`) |

Jars nested in plugin folders (`plugins/<X>/libs/*.jar`) are scanned by the pre-load scan (`Roots` walks `plugins/`
recursively) and the real-time file watcher registers subfolders as they appear, so a jar dropped there is scanned too.
Two plugins cannot share a name (Paper refuses the second), so one plugin cannot claim another's folder while both load.

Writes are caught for `FileOutputStream/FileWriter/PrintWriter/PrintStream/Formatter/FileHandler`, `RandomAccessFile`
(with `w`), `Files.write/writeString/newOutputStream/newBufferedWriter/newByteChannel/copy/move/delete/createFile`,
`FileChannel.open`, `File.delete/renameTo/createNewFile`, with `..`, upper-case extensions and the
Windows `x.jar.` / `x.jar::$DATA` spellings resolved first (symlinks are resolved by canonical path; that is untested on the
Windows machine this was built on, which cannot create them). Reflection (`Class.forName`, `getMethod`, `Constructor.newInstance`,
`Method.invoke`, also through `Method.invoke` itself) and `MethodHandles.Lookup` are judged the same way; a method
handle to a write/command call is blocked when it is created because its arguments cannot be seen later.

`guardio/guardio.properties`:
```
runtime-gate=block            # block (default) | monitor (log only) | off
runtime-allow=MyBackup.jar:exec;Updater.jar:network-classloader,jar-write
```
Every decision prints `[Guardio-Gate] BLOCKED|ALLOWED|SEEN <plugin jar> <action> <target>` and is appended to
`guardio/runtime-gate.log`; the first block per plugin is also sent to the Discord webhook. Names are the jar file
names exactly as the log shows them. Plugins that legitimately do these things (a library downloader, a backup
plugin that runs `tar`, a plugin that extracts a native library and loads it) need an entry in `runtime-allow`.

How it is wired: the gate runtime (`com.fizz.pluginguard.rt`) is copied to `guardio/gate-rt.jar` at start-up and
appended to the bootstrap class path, because Paper's plugin class loaders cannot see classes that only sit on
the agent's class path. The JVM then prints "Sharing is only supported for boot loader classes" (application class
data sharing is off). The transformer needs `java.lang.classfile` (JDK 24+), so this is part of the Paper 26.3
build (`build-26.3.sh`) only; the Maven 1.21 build does not include it. If a class cannot be rewritten the gate logs
`transform-failed ... UNGATED`, notifies, and leaves that class as it was.

**What it does not stop.** Code that is not in a plugin jar (the server, Paper's `libraries:` downloads, classes a
plugin defines at run time after you allowed `define-class`); JNI/native code that is already loaded; `sun.misc.Unsafe`
(shaded libraries use it, so it is not blocked), which can reach the gate's own memory; `MethodHandle` calls to
JDK methods not listed above; plain sockets (a reverse shell without `exec`, data exfiltration); a plugin that only
reads other plugins' memory or data; a malicious file dropped in an earlier run and loaded now; a transform
failure (class stays ungated, but is reported); and anyone who can edit the start command or the files outside the
JVM. The gate narrows what a new, unknown plugin can do, it does not make a trusted-but-compromised plugin safe.

