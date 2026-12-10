package com.blanktick.desktop.remediate

import java.io.File
import java.nio.channels.FileChannel
import java.nio.file.StandardOpenOption

/**
 * One fix at a time across processes.
 *
 * The Blanktick window and `Blanktick --mcp` (launched by an AI client) are
 * separate processes with separate memory, so `@Synchronized` alone could not
 * stop the person pressing Undo while an assistant undid the same fix. An OS
 * file lock beside the journal makes "is this still undoable? run it, log it"
 * one step for every process that uses the same log.
 *
 * The lock is released by the OS if the process dies, so a crash cannot leave
 * fixes blocked.
 */
internal object FixLock {
    fun <T> hold(journal: File, block: () -> T): T {
        val dir = journal.absoluteFile.parentFile ?: return block()
        if (!dir.isDirectory && !dir.mkdirs()) return block()
        val lockFile = File(dir, "fixes.lock")
        return FileChannel.open(lockFile.toPath(), StandardOpenOption.CREATE, StandardOpenOption.WRITE).use { ch ->
            ch.lock().use { block() }
        }
    }
}
