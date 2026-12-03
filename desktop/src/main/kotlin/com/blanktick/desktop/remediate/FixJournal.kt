package com.blanktick.desktop.remediate

import com.blanktick.core.json.Json
import com.blanktick.core.json.JsonValue
import com.blanktick.desktop.Settings
import java.io.File
import java.time.Instant
import java.util.UUID

/**
 * Every fix attempt, one JSON object per line, in `fixes.jsonl` beside the
 * settings file.
 *
 * Unlike scan history this is not optional and not gated by a setting: it is
 * what makes a fix undoable, and a change to someone's machine with no record
 * of what it replaced is the thing this whole feature has to avoid. It holds
 * the setting values a fix replaced (registry values, a hosts line, a Run-key
 * command) — never a password; the fixes that would need one to undo are
 * marked irreversible instead.
 */
object FixJournal {

    data class Entry(
        val id: String,
        val at: Long,
        val fixId: String,
        val target: Target,
        val actor: Actor,
        val status: FixStatus,
        val message: String,
        val before: Map<String, String>,
        val after: Map<String, String>,
        /** For an UNDONE entry, the id of the entry it reverted. */
        val undoes: String? = null
    )

    fun file(): File = File(Settings.file().parentFile, "fixes.jsonl")

    @Synchronized
    fun append(
        fixId: String,
        target: Target,
        actor: Actor,
        status: FixStatus,
        message: String,
        before: Map<String, String>,
        after: Map<String, String>,
        undoes: String? = null,
        at: File = file()
    ): Entry {
        val e = Entry(
            id = UUID.randomUUID().toString().substring(0, 8),
            at = System.currentTimeMillis(),
            fixId = fixId, target = target, actor = actor, status = status,
            message = message, before = before, after = after, undoes = undoes
        )
        runCatching {
            at.parentFile?.mkdirs()
            at.appendText(Json.write(encode(e)) + "\n", Charsets.UTF_8)
        }
        return e
    }

    fun all(at: File = file()): List<Entry> =
        if (!at.isFile) emptyList()
        else at.readLines(Charsets.UTF_8).mapNotNull { line ->
            if (line.isBlank()) null else Json.parseOrNull(line)?.let(::decode)
        }

    fun find(id: String, at: File = file()): Entry? = all(at).firstOrNull { it.id == id }

    /** An applied entry that has not since been undone. */
    fun undoable(entry: Entry, at: File = file()): Boolean =
        entry.status == FixStatus.APPLIED &&
            FixCatalog.byId(entry.fixId)?.reversible == true &&
            all(at).none { it.undoes == entry.id }

    fun render(entries: List<Entry>, at: File = file()): String = buildString {
        if (entries.isEmpty()) {
            append("No fixes have been applied with Blanktick on this computer.")
            return@buildString
        }
        val undone = entries.mapNotNull { it.undoes }.toSet()
        entries.sortedByDescending { it.at }.forEach { e ->
            append(Instant.ofEpochMilli(e.at)).append("  [").append(e.id).append("]  ")
            append(e.status.name).append("  ").append(e.fixId).append("  on ").append(e.target.key)
            append("  by ").append(e.actor.name.lowercase())
            if (e.undoes != null) append("  (reverts ").append(e.undoes).append(")")
            if (e.status == FixStatus.APPLIED && e.id in undone) append("  — since undone")
            else if (e.status == FixStatus.APPLIED && FixCatalog.byId(e.fixId)?.reversible == true) append("  — undo available")
            append('\n')
            if (e.message.isNotBlank()) append("    ").append(e.message).append('\n')
        }
    }

    private fun map(m: Map<String, String>): JsonValue =
        Json.obj(*m.map { (k, v) -> k to Json.str(v) }.toTypedArray())

    private fun encode(e: Entry): JsonValue = Json.obj(
        "id" to Json.str(e.id),
        "at" to JsonValue.Num(e.at.toDouble()),
        "fixId" to Json.str(e.fixId),
        "ruleId" to Json.str(e.target.ruleId),
        "subject" to Json.str(e.target.subject),
        "title" to Json.str(e.target.title),
        "evidence" to map(e.target.evidence),
        "actor" to Json.str(e.actor.name),
        "status" to Json.str(e.status.name),
        "message" to Json.str(e.message),
        "before" to map(e.before),
        "after" to map(e.after),
        "undoes" to (e.undoes?.let { Json.str(it) } ?: JsonValue.Null)
    )

    private fun strings(v: JsonValue?): Map<String, String> =
        (v as? JsonValue.Obj)?.fields?.mapNotNull { (k, x) -> x.asString?.let { k to it } }?.toMap().orEmpty()

    private fun decode(j: JsonValue): Entry? = runCatching {
        Entry(
            id = j["id"]!!.asString!!,
            at = (j["at"] as JsonValue.Num).value.toLong(),
            fixId = j["fixId"]!!.asString!!,
            target = Target(
                ruleId = j["ruleId"]!!.asString!!,
                subject = j["subject"]?.asString.orEmpty(),
                evidence = strings(j["evidence"]),
                title = j["title"]?.asString.orEmpty()
            ),
            actor = Actor.valueOf(j["actor"]!!.asString!!),
            status = FixStatus.valueOf(j["status"]!!.asString!!),
            message = j["message"]?.asString.orEmpty(),
            before = strings(j["before"]),
            after = strings(j["after"]),
            undoes = j["undoes"]?.asString
        )
    }.getOrNull()
}
