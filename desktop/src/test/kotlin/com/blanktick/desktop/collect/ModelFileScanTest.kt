package com.blanktick.desktop.collect

import java.io.File
import java.nio.file.Files
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ModelFileScanTest {

    private fun bytes(vararg parts: Any): ByteArray = buildList {
        parts.forEach { p ->
            when (p) {
                is String -> addAll(p.toByteArray(Charsets.ISO_8859_1).toList())
                is Int -> add(p.toByte())
                else -> error("bad part")
            }
        }
    }.toByteArray()

    // protocol 0: GLOBAL os system, then call it with 'calc'
    private val proto0 = bytes("cos\nsystem\n(S'calc'\ntR.")

    // protocol 4: STACK_GLOBAL posix.system via SHORT_BINUNICODE + MEMOIZE
    private val proto4 = bytes(0x80, 4, 0x8c, 5, "posix", 0x94, 0x8c, 6, "system", 0x94, 0x93, 0x94,
        0x8c, 4, "calc", 0x94, 0x85, 0x94, "R", 0x94, ".")

    // what a normal PyTorch state dict references
    private val benign = bytes(0x80, 2, "ccollections\nOrderedDict\nq", 0, ")Rq", 1, ".")

    @Test fun `protocol 0 global is read`() =
        assertEquals(listOf("os.system"), ModelFileScan.pickleImports(proto0))

    @Test fun `protocol 4 stack global is read`() =
        assertEquals(listOf("posix.system"), ModelFileScan.pickleImports(proto4))

    @Test fun `ordinary state dict is not dangerous`() {
        val refs = ModelFileScan.pickleImports(benign)!!
        assertEquals(listOf("collections.OrderedDict"), refs)
        assertTrue(refs.none(ModelFileScan::isDangerous))
    }

    @Test fun `non pickle bytes are not a pickle`() {
        assertNull(ModelFileScan.pickleImports("GGUF\u0003\u0000".toByteArray()))
        assertNull(ModelFileScan.pickleImports(ByteArray(0)))
    }

    @Test fun `danger list matches modules and exact builtins only`() {
        assertTrue(ModelFileScan.isDangerous("subprocess.Popen"))
        assertTrue(ModelFileScan.isDangerous("builtins.eval"))
        assertTrue(!ModelFileScan.isDangerous("builtins.set"))
        assertTrue(!ModelFileScan.isDangerous("torch._utils._rebuild_tensor_v2"))
        assertTrue(!ModelFileScan.isDangerous("osmosis.thing"))
    }

    @Test fun `pytorch zip with a booby trapped data pkl is found`() {
        val dir = Files.createTempDirectory("bt-models").toFile()
        try {
            ZipOutputStream(File(dir, "model.pt").outputStream()).use { z ->
                z.putNextEntry(ZipEntry("archive/data.pkl")); z.write(proto4); z.closeEntry()
                z.putNextEntry(ZipEntry("archive/data/0")); z.write(ByteArray(16)); z.closeEntry()
            }
            File(dir, "clean.pkl").writeBytes(benign)
            File(dir, "weights.safetensors").writeBytes(ByteArray(32))
            val r = ModelFileScan.scan(listOf(dir to 2))
            assertEquals(2, r.scanned)
            assertEquals(1, r.unsafe.size)
            assertTrue(r.unsafe.single().path.endsWith("model.pt"))
            assertEquals(listOf("posix.system"), r.unsafe.single().imports)
        } finally {
            dir.deleteRecursively()
        }
    }
}
