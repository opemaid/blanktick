package com.blanktick.desktop.collect

import com.blanktick.desktop.Settings
import java.io.File
import java.util.Properties

/**
 * Remembers a fingerprint of each MCP server entry (program, arguments, settings) between
 * scans, so DSK-AI-011 can say "the tool your AI was given under this name is no longer
 * the one you set up" (the MCP "rug pull").
 *
 * Stored next to the app's settings (`mcp-baseline.conf`) as `config file|server = fingerprint`.
 * Only fingerprints are stored, never the entries (they can hold keys). Nothing leaves the
 * machine. A change is reported once and the new entry is then remembered, like
 * [NetworkBaseline]: a deliberate edit does not alarm forever, and a silent swap is still
 * reported on the scan that sees it.
 */
internal object McpBaseline {

    private fun file(): File = File(Settings.file().parentFile, "mcp-baseline.conf")

    /** Keys whose fingerprint differs from the remembered one. Empty = none changed. */
    fun compareAndRemember(current: Map<String, String>, store: File = file()): List<String> {
        if (current.isEmpty()) return emptyList()
        val props = Properties()
        runCatching { if (store.isFile) store.inputStream().use { props.load(it) } }
        val changed = current.filter { (k, fp) -> props.getProperty(k)?.let { it != fp } == true }.keys.sorted()
        var dirty = false
        current.forEach { (k, fp) -> if (props.getProperty(k) != fp) { props.setProperty(k, fp); dirty = true } }
        if (dirty) runCatching {
            store.parentFile?.mkdirs()
            store.outputStream().use { props.store(it, "Blanktick: MCP server entry fingerprints. Local only, no keys stored.") }
        }
        return changed
    }
}
