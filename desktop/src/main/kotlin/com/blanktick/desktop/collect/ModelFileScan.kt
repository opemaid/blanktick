package com.blanktick.desktop.collect

import com.blanktick.core.model.UnsafeModelFile
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.util.zip.ZipFile

/**
 * Finds AI model files that run code when they are loaded.
 *
 * Many models are shared as Python pickles (.pkl, .pt, .pth, .bin, .ckpt, .joblib). Loading
 * a pickle executes whatever functions it names: a model file can say "call os.system with
 * this command", and loading it does exactly that. This is how malicious models on public
 * model hubs work, and what Protect AI's ModelScan and HiddenLayer sell scanners for.
 *
 * This reads the pickle's instructions (opcodes) without running them and reports any that
 * import a function able to run commands, open connections or load more code. PyTorch's
 * zip format is opened and its embedded pickles read the same way. Safe formats
 * (.safetensors, .gguf, .onnx) hold only numbers and are skipped.
 *
 * Local file reads only: no network, nothing executed, nothing changed.
 */
internal object ModelFileScan {

    data class Result(val scanned: Int, val unsafe: List<UnsafeModelFile>)

    private val PICKLE_EXT = setOf("pkl", "pickle", "pt", "pth", "bin", "ckpt", "joblib", "dat")
    private const val MAX_FILES = 400
    private const val MAX_PICKLE_BYTES = 64L * 1024 * 1024

    /** Module (or module.name) prefixes that mean "this file can act on your computer". */
    private val DANGEROUS = listOf(
        "os.", "posix.", "nt.", "subprocess.", "pty.", "commands.", "shutil.", "socket.", "ssl.",
        "requests.", "urllib.", "http.", "httplib.", "ftplib.", "smtplib.", "telnetlib.", "webbrowser.",
        "ctypes.", "cffi.", "importlib.", "imp.", "runpy.", "code.", "codeop.", "pickle.", "_pickle.",
        "marshal.", "types.", "sys.", "multiprocessing.", "asyncio.subprocess", "pip.", "setuptools.",
        "builtins.eval", "builtins.exec", "builtins.compile", "builtins.__import__", "builtins.open",
        "builtins.getattr", "builtins.setattr", "builtins.globals", "builtins.breakpoint", "builtins.input",
        "__builtin__.eval", "__builtin__.exec", "__builtin__.compile", "__builtin__.__import__",
        "__builtin__.open", "__builtin__.getattr", "__builtin__.execfile", "__builtin__.file",
        "operator.attrgetter", "operator.methodcaller", "functools.partial", "numpy.load", "torch.load",
        "joblib.load", "dill.", "cloudpickle.",
    )

    /** Where people keep downloaded models. Depth-limited; caches searched deeper. */
    fun defaultRoots(): List<Pair<File, Int>> {
        val home = System.getenv("USERPROFILE")?.let(::File) ?: File(System.getProperty("user.home"))
        return listOf(
            File(home, "Downloads") to 3, File(home, "Desktop") to 3, File(home, "Documents") to 4,
            File(home, ".cache/huggingface") to 8, File(home, ".cache/torch") to 6,
            File(home, "AppData/Local/ComfyUI") to 6, File(home, "ComfyUI/models") to 5,
        )
    }

    fun scan(roots: List<Pair<File, Int>> = defaultRoots()): Result {
        val unsafe = mutableListOf<UnsafeModelFile>()
        var scanned = 0
        for ((root, depth) in roots) {
            if (!root.isDirectory) continue
            root.walkTopDown().maxDepth(depth).onEnter { !it.name.startsWith(".git") && it.name != "node_modules" }
                .filter { it.isFile && it.extension.lowercase() in PICKLE_EXT }
                .forEach { f ->
                    if (scanned >= MAX_FILES) return@forEach
                    val found = runCatching { importsOf(f) }.getOrNull() ?: return@forEach
                    scanned++
                    val bad = found.filter(::isDangerous).distinct().sorted()
                    if (bad.isNotEmpty()) unsafe += UnsafeModelFile(f.absolutePath, bad.take(8))
                }
        }
        return Result(scanned, unsafe)
    }

    fun isDangerous(ref: String): Boolean {
        val r = ref.trim()
        return DANGEROUS.any { d -> if (d.endsWith(".")) r.startsWith(d) || r == d.dropLast(1) else r == d || r.startsWith("$d.") }
    }

    /** Every `module.name` a model file would import when loaded, or null if it is not a pickle. */
    fun importsOf(f: File): List<String>? {
        val head = f.inputStream().use { it.readNBytes(4) }
        if (head.size >= 2 && head[0] == 'P'.code.toByte() && head[1] == 'K'.code.toByte()) {
            ZipFile(f).use { zip ->
                val out = mutableListOf<String>()
                var any = false
                zip.entries().asSequence().filter { it.name.endsWith(".pkl") || it.name.endsWith("/data") }.take(20)
                    .forEach { e ->
                        zip.getInputStream(e).use { s -> pickleImports(readCapped(s))?.let { any = true; out += it } }
                    }
                return if (any) out else null
            }
        }
        return f.inputStream().use { pickleImports(readCapped(it)) }
    }

    private fun readCapped(s: InputStream): ByteArray {
        val buf = ByteArrayOutputStream()
        val chunk = ByteArray(64 * 1024)
        var total = 0L
        while (total < MAX_PICKLE_BYTES) {
            val n = s.read(chunk)
            if (n < 0) break
            buf.write(chunk, 0, n)
            total += n
        }
        return buf.toByteArray()
    }

    /**
     * Walks pickle opcodes (protocols 0-5) and returns the globals it references, or null
     * if the bytes are not a pickle. Unknown opcodes end the walk early (what was found
     * so far is still returned): this reads, it never executes.
     */
    fun pickleImports(b: ByteArray): List<String>? {
        if (b.isEmpty()) return null
        val first = b[0].toInt() and 0xff
        // A pickle starts with PROTO (0x80) or, for protocol 0/1, a plausible opcode.
        if (first != 0x80 && first.toChar() !in "(]}cN".toCharArray()) return null
        val out = mutableListOf<String>()
        val strings = ArrayDeque<String>()   // recent string pushes, for STACK_GLOBAL
        val memo = HashMap<Long, String>()
        var i = 0
        var sawStop = false
        fun u(n: Int): Long { var v = 0L; for (k in 0 until n) v = v or ((b[i + k].toLong() and 0xff) shl (8 * k)); return v }
        fun line(): String { val s = i; while (i < b.size && b[i] != '\n'.code.toByte()) i++; val r = String(b, s, i - s, Charsets.ISO_8859_1); i++; return r }
        fun push(s: String) { strings.addLast(s); if (strings.size > 8) strings.removeFirst() }
        try {
            loop@ while (i < b.size) {
                val op = b[i++].toInt() and 0xff
                when (op) {
                    0x80 -> i += 1                                        // PROTO
                    0x95 -> i += 8                                        // FRAME
                    'c'.code, 'i'.code -> { val m = line(); val n = line(); out += "$m.$n" }   // GLOBAL, INST
                    0x93 -> {                                             // STACK_GLOBAL
                        val n = strings.removeLastOrNull(); val m = strings.removeLastOrNull()
                        if (m != null && n != null) out += "$m.$n" else out += "?.?"
                    }
                    'X'.code -> { val n = u(4).toInt(); i += 4; push(String(b, i, n, Charsets.UTF_8)); i += n }
                    0x8c -> { val n = u(1).toInt(); i += 1; push(String(b, i, n, Charsets.UTF_8)); i += n }
                    0x8d -> { val n = u(8).toInt(); i += 8; push(String(b, i, n, Charsets.UTF_8)); i += n }
                    'T'.code -> { val n = u(4).toInt(); i += 4; push(String(b, i, n, Charsets.ISO_8859_1)); i += n }
                    'U'.code -> { val n = u(1).toInt(); i += 1; push(String(b, i, n, Charsets.ISO_8859_1)); i += n }
                    'V'.code, 'S'.code -> push(line().trim('\'', '"'))
                    'B'.code -> { val n = u(4); i += 4 + n.toInt() }
                    'C'.code -> { val n = u(1); i += 1 + n.toInt() }
                    0x8e, 0x96 -> { val n = u(8); i += 8 + n.toInt() }
                    'J'.code -> i += 4
                    'K'.code -> i += 1
                    'M'.code -> i += 2
                    'I'.code, 'L'.code, 'F'.code, 'P'.code -> line()
                    'G'.code -> i += 8
                    0x8a -> { val n = u(1).toInt(); i += 1 + n }
                    0x8b -> { val n = u(4).toInt(); i += 4 + n }
                    'p'.code -> { val k = line().toLongOrNull(); if (k != null) strings.lastOrNull()?.let { memo[k] = it } }
                    'q'.code -> { val k = u(1); i += 1; strings.lastOrNull()?.let { memo[k] = it } }
                    'r'.code -> { val k = u(4); i += 4; strings.lastOrNull()?.let { memo[k] = it } }
                    0x94 -> strings.lastOrNull()?.let { memo[memo.size.toLong()] = it }   // MEMOIZE
                    'g'.code -> line().toLongOrNull()?.let { memo[it] }?.let(::push)
                    'h'.code -> { val k = u(1); i += 1; memo[k]?.let(::push) }
                    'j'.code -> { val k = u(4); i += 4; memo[k]?.let(::push) }
                    0x82 -> i += 1
                    0x83 -> i += 2
                    0x84 -> i += 4
                    '.'.code -> { sawStop = true; if (i >= b.size) break@loop }      // STOP (more pickles may follow)
                    '('.code, ')'.code, ']'.code, '}'.code, 'N'.code, 0x88, 0x89, 'R'.code, 'b'.code, 'a'.code,
                    'e'.code, 's'.code, 'u'.code, 't'.code, 0x85, 0x86, 0x87, 'l'.code, 'd'.code, 'o'.code, 0x81,
                    0x92, '0'.code, '1'.code, '2'.code, 0x8f, 0x90, 0x91, 0x97, 0x98, 'Q'.code -> {}
                    else -> break@loop
                }
            }
        } catch (_: IndexOutOfBoundsException) {
            // truncated or not really a pickle: keep what was read
        } catch (_: NegativeArraySizeException) {
        }
        return if (out.isEmpty() && !sawStop) null else out
    }
}
