# Guardio 🌱

**A multi‑context integrity‑enforcement and malware‑remediation engine for Paper‑family Minecraft servers (1.19 to 26.3).**
Guardio operates as a single self‑contained artifact exposing **three JVM entry points** — a process‑supervising
**launcher** (`Main-Class`), a pre‑load **instrumentation agent** (`Premain-Class`/`Agent-Class`), and an
in‑process **Bukkit plugin** — and applies a **four‑layer detection pipeline** over a **content‑addressable,
path‑mirrored trust store** to detect, quarantine, restore, and autonomously re‑provision tampered or
weaponized JAR artifacts across the entire server tree.

## About

Guardio is a server-side security tool for owners of Paper and Purpur 1.19 to 26.3 Minecraft servers who worry about infected or cracked plugin jars. It checks every jar against a trusted baseline at three points (before the server JVM starts, before plugins load, and while the server runs) and restores clean copies when a jar changes. Status: v1.0.0, one jar built with `build.sh`, with a test harness; it protects a clean baseline and is not a host-level antivirus, so an already compromised machine still needs cleaning first.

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
| L3 | **Signed rule pack** | whole‑jar SHA‑256/SHA‑1 membership test against the cached, Ed25519‑signed rule pack (also feeds the L2 entry/file/content rules; see "Signed rule packs") | **authoritative — overrides trust** | O(1) |
| L4 | **Heuristic (report‑only)** | constant‑pool analysis of what each class really calls: a web fetch in, or directly linked to, code that runs OS commands or defines classes; a `URLClassLoader` opened on a web address; two or more of {runs commands, defines classes, loads extra jars, bundles native code}. The report names the classes. A web fetch alone (update checks, bStats) is not reported, and a dropper that splits fetching and running over packages that never refer to each other is not either: the runtime gate still blocks the command itself | advisory — **never auto‑quarantines** | O(bytes), plugins‑scope only |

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

## 7a. Response: act at once, never fail open

- **While the server runs** (`response.on-infection`): `disable` (default) disables the loaded plugin that runs an
  infected jar right away - listeners, tasks, services, channels and commands are force-cleared and its threads
  interrupted - alerts the console, ops and Discord, and leaves the jar staged for quarantine at shutdown.
  `shutdown` does the same and then stops the server; `report` only logs and alerts. A hit in Paper's own
  `libraries/` is reported, never moved (Paper re-verifies those files).
- **Pre-load agent is fail-closed per jar**: a jar that cannot be scanned (corrupt, unreadable, out of memory,
  any error) is moved to `guardio/quarantine` - or replaced by its vault copy - instead of being loaded. If the whole
  pass crashes, or the runtime gate cannot be installed, the agent stops the server (`fail-closed=true` in `guardio/guardio.properties`, the default).
- **Rule changes re-scan everything**: each layer stores a fingerprint of its active rules plus the hashes it found
  clean in `guardio/sigset-<layer>.txt`. When a built-in signature, the config or the engine changes, every jar
  (vault-trusted ones too) and every vault copy is scanned again; an infected vault copy is moved to
  `guardio/quarantine-vault/` and is never restored.
- **Coverage**: `plugins/` (with `update/` and `.paper-remapped/`), `libraries/`, `cache/` and `versions/` are always
  guarded, whatever `scanning.roots` lists. Libraries, cache, versions and remapped jars get signature + threat-feed
  checks only (no heuristics, no vault copy).
- **Honeypot** canaries deploy once; later boots only re-create missing ones and report what was tripped meanwhile.
- Limits: Java cannot kill a thread that ignores interrupt or undo what a plugin did before it was disabled - use
  `on-infection: shutdown` if that is not acceptable.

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

**Signed rule packs.** New malware rules reach servers without a new jar: Guardio downloads
`docs/rules/guardio-rules.txt` and its detached Ed25519 signature `guardio-rules.txt.sig` over https, keeps the
last good copy in `guardio/rules/`, and takes a new pack only if the signature verifies against the key built
into the jar and its `version:` is higher than the cached one. Rules: `entry:`, `file:`, `content:`, `sha256:`,
`sha1:`. The launcher, the pre‑load agent and the plugin load the pack through the same code. `threat-feed.url`
(or `threat-feed-url` in `guardio.properties`) blank = the official pack, `off` = never download. An unsigned
remote list is not read; your own hashes go in `guardio/threat-feed.txt` (local file, never downloaded).
Pack owner: `java -cp guardio.jar com.fizz.pluginguard.RulePackTool keygen <dir>` / `sign <privkey> <file>`.
The key is built into the jar, so the owner of the private key is trusted by every server; if that key is lost
or leaked a new jar with a new key has to be released.

**Downloads.** The healer uses https only and installs a jar only if it matches a hash the source published
(Modrinth) or one pinned in `sources.yml`, its `plugin.yml` name matches, and it passes the signature scan, the
rule‑pack hash check and the heuristic scan. The server jar download is https only (optional
`server-jar-sha256` in `guardio.properties`). The download endpoint takes `Authorization: Bearer <token>` only,
locks an address out after 10 failed attempts a minute, and the Discord webhook must be https and cannot ping
`@everyone`/`@here` or arbitrary roles.

---

## 9. Boundary conditions (honest limits)

**Developer mode.** Operators who compile their own plugins set `dev-plugins=NameA.jar,NameB.jar` in
`guardio/guardio.properties` (exact jar file names, case‑insensitive; `.jar` is optional; no substrings, wildcards or paths). A change to a matching jar is **re‑baselined** (the vault is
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
- **Signed state.** `guardio/vault.manifest` (path, SHA‑256, size, time per vault copy) and `guardio/guardio.self`
  carry an HMAC‑SHA256 made with a key kept **outside** the server folder
  (`<user.home>/.guardio/<16 hex of sha256(server path)>.key`, 32 random bytes, owner‑only where the OS allows).
  Malware that swaps `plugins/X.jar` *and* `guardio/vault/X.jar` is caught: the copy no longer matches its signed
  hash, so it is not trusted, not restored from and never re‑trusted automatically (`/guardio trust <jar>` by
  hand clears it). A manifest with a bad signature, a manifest with no key, or a key with no manifest makes the whole
  vault untrusted until the operator runs `/guardio rebaseline` (or `java -jar guardio.jar --rebaseline-vault`).
  Keep `~/.guardio` when you move or rebuild the server (containers: mount it), or you will have to re‑baseline.
  When the self‑check finds Guardio's own jar or `guardio.self` tampered, `self-protect=warn` (default) keeps the
  server running but **locks Guardio down** for that run: nothing new is trusted or mapped, no auto‑heal, a red
  line on every scan and a Discord alert. The record is not re‑baselined on its own; accept a legitimate update
  with `java -jar guardio.jar --accept-self`. **Honest scope:** code running as the same OS user can read the key.
- **Obfuscation.** The Maven `release` profile runs ProGuard to rename internal classes and strip debug info
  (deterrence against decompilation, not invincibility). `build.sh` makes readable jars only.

## Versions and build

**One jar, `guardio-v1.0.0.jar`, for Paper 1.19 to 26.3.** It is Java 17 bytecode, so it runs on whatever Java the
server needs (17, 21 or 25). `api-version` is 1.19.

Run on a live server: Paper 1.19 and 1.19.4 (Java 17), 1.20.6 and 1.21.11 (Java 21), 26.3 (Java 25). The versions in
between (1.19.1 - 1.19.3, 1.20 - 1.20.5, 1.21 - 1.21.10, 26.1, 26.2) use the same code paths and are expected to work,
but have not been run. Spigot, Purpur and Folia have not been run either.

```
./build.sh <paper server folder that has run once> [maven repository, default ~/.m2/repository]
```

Git Bash, a JDK 17 or newer, no Maven. Give it a Paper **1.19** server, so that nothing newer than the oldest supported
API can slip in. It needs ASM 9.9.1 (`asm`, `asm-tree`, `asm-commons`) in the Maven repository, moves ASM into
`com.fizz.pluginguard.asm` so it cannot clash with the server's or a plugin's copy (BSD licence in
`META-INF/licenses/`), and writes `out/guardio-v1.0.0.jar`, `out/GuardioTester.jar` and `out/GateProbe.jar`.
`pom.xml` describes the same build (release 17, maven-shade relocation); **it has not been run**, so treat
`mvn package` and the `release` profile as untested.

Tests (no server): `./run-tests.sh [--java <java>] <paper server folder> [clean jars...]` runs every suite on the given
Java. On a runtime without a compiler the fixtures are compiled with the `javac` on the PATH.
`test-harness/VerifyRewrite.java` puts every class of a server's own libraries through the gate and links it.

Differences on older servers:
- **Java 17** cannot close an HTTP client; its thread ends when the client is garbage collected.
- **Paper 1.19** has the old plugin manager (1.19.4 has Paper's own): `/guardio reload` uses it and calls `onLoad` itself.
- **Paper 1.20.5 - 1.21.x** rewrite a plugin's reflection and `defineClass` calls into calls on their own
  `PaperReflectionHolder` before the gate sees them; the gate watches those calls too.

Behaviour fixed earlier and part of this jar:
- `/guardio reload <plugin>`: the plain command stayed bound to the old, disabled instance; commands are now removed by
  label and the command tree is re-synced.
- A normal `stop` dropped the staged quarantine/restore (the shutdown hook was removed in onDisable); it now runs.
- `/guardio trust` and `/guardio allow` now cancel a fix staged for that jar, so a trusted rebuild is not reverted.

## Runtime behaviour gate

Signatures only catch malware someone has already seen. The gate watches what plugin code **does**. The pre-load
agent registers a class transformer that rewrites every class that comes from under `plugins/` (a jar of any name,
or a folder), from a file this server run wrote, or from an unknown class loader outside the server's own folders.
The JDK, the server, `libraries/` and Guardio's own jar (matched by SHA-256) are left alone. Before each of these
calls the rewritten code asks the gate, which allows it, logs it, or throws `SecurityException`:

| action (`runtime-allow` token) | calls watched | default |
|---|---|---|
| `exec` | `Runtime.exec`, `ProcessBuilder.start/startPipeline`, `Runtime::exec` style method references | block |
| `network-classloader` | `new URLClassLoader` / `URLClassLoader.newInstance` with a non-local URL (http, https, UNC share) | block |
| `define-class` | `ClassLoader.defineClass`, `Lookup.defineClass/defineHiddenClass`; compiling at run time: `JShell`, `ToolProvider.getSystemJavaCompiler/getSystemToolClassLoader`, `com.sun.tools.javac.*`, `findFirst("javac"/"jshell"/...)`, `ServiceLoader` of those types | block |
| `native-load` | `System.load/loadLibrary`, `Runtime.load/loadLibrary`, foreign-function `Linker.nativeLinker` (`CLinker.getInstance` on Java 17), `SymbolLookup.libraryLookup` | block |
| `dropped-code-load` | loading (URLClassLoader on a file URL, `System.load`) a file that plugin code wrote earlier in this server run | block |
| `jar-write` | writing, moving over, copying over, deleting a `*.jar`, `.bat/.cmd/.sh/.ps1/.vbs/.exe` anywhere under the server folder; opening another plugin's jar as a zip file system | block |
| `guardio-write` | any write or delete under `guardio/` | block |
| `guardio-command` | dispatching/chatting/executing `guardio`, `pluginguard` or their plugin.yml aliases; disabling Guardio; calling or reflecting on `com.fizz.pluginguard.*`; cancelling Guardio's tasks, unregistering its listeners or services, `HandlerList.unregisterAll()`, `disablePlugins/clearPlugins`; changing a `guardio.*` system property or replacing/clearing the system properties; `System.setSecurityManager` (Java 17 still allows it) | block |
| `attach-agent`, `load-plugin` | `VirtualMachine.attach`, loading an agent through the `DiagnosticCommand` bean; `PluginManager.loadPlugin(s)` | block |
| `infected-load` | a URLClassLoader (`new`, `newInstance`, `addURL`) on a local jar that fails the signature scan or the rule-pack hash check, or a class defined from such a jar | block |
| `unchecked-class` | a plugin class the gate could not rewrite (see `runtime-gate-unchecked`) | refuse |

Method references (`Bukkit::dispatchCommand`, `Files::delete`, `scheduler::cancelTasks`) are checked too. Cancelling
a plugin's own tasks and unregistering its own listeners works as before.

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
runtime-gate-unchecked=refuse # refuse (default) | allow: a plugin class the gate cannot rewrite
```
Every decision prints `[Guardio-Gate] BLOCKED|ALLOWED|SEEN <plugin jar> <action> <target>` and is appended to
`guardio/runtime-gate.log`; the first block per plugin is also sent to the Discord webhook. Names are the jar file
names exactly as the log shows them (code that is not a jar directly under `plugins/` is named by its path, so it
cannot borrow another jar's allowance). Plugins that legitimately do these things (a library downloader, a backup
plugin that runs `tar`, a plugin that extracts a native library and loads it) need an entry in `runtime-allow`.

How it is wired: the gate runtime (`com.fizz.pluginguard.rt`) is copied to `guardio/gate-rt.jar` at start-up and
appended to the bootstrap class path, because Paper's plugin class loaders cannot see classes that only sit on
the agent's class path. The JVM then prints "Sharing is only supported for boot loader classes" (application class
data sharing is off).

The transformer uses ASM. It only adds straight-line code with new local variables, so a class keeps its own stack map
frames and no type is ever looked up or loaded while a class is rewritten. A class file from a Java newer than ASM
knows is read under the newest number ASM knows and written back with its own; if it then holds something ASM really
cannot read (a new kind of constant or instruction), it is refused like any other class that cannot be rewritten. A
later Java that adds such a thing therefore needs a newer ASM in the build.

**A class that cannot be rewritten does not run.** The gate replaces it with a class of the same name that throws
`Guardio could not check this class` when it is initialised, logs `BLOCKED <jar> unchecked-class` and notifies.
`runtime-gate-unchecked=allow`, `runtime-allow=<jar>:unchecked-class` or monitor mode load it unchecked instead.
A missing optional dependency does not matter to the rewrite: the class links exactly as it would unmodified.

**The lock is one-way.** Once Guardio has locked itself down, the lock is latched in the gate's bootstrap class for
the life of the JVM; the `guardio.locked` system property only carries it into the launcher's child process.

**What it does not stop.** Code of the server itself and of `libraries/` (including what a plugin asks Paper to
download there with `libraries:`); classes a plugin defines at run time after you allowed `define-class`; JNI/native
code that is already loaded; `sun.misc.Unsafe` (shaded libraries use it, so it is not blocked), which can reach the
gate's own memory; reflection into server internals (for example clearing a listener list through its private fields,
or `setEnabled(false)` on Guardio through reflection); script engines and interpreters a plugin ships itself; plain
sockets (a reverse shell without `exec`, data exfiltration); a plugin that only reads other plugins' memory or data;
malware no signature knows yet, loaded as a jar (its calls are still gated); and anyone who can edit the start command
or the files outside the JVM. The gate narrows what a new, unknown plugin can do, it does not make a trusted-but-compromised plugin safe.

