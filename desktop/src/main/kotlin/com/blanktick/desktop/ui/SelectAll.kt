package com.blanktick.desktop.ui

import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocal
import androidx.compose.runtime.SideEffect

/**
 * Ctrl+A for a SelectionContainer.
 *
 * Compose Multiplatform 1.9's desktop SelectionContainer has a select-all
 * (`SelectionManager.selectAll`) but binds no key to it, and its right-click menu
 * offers only Copy — measured: Ctrl+A selected nothing, even with the container
 * focused. The function is `internal` to compose-foundation, so it is reached by
 * reflection: the container's registrar holds a select-all callback whose
 * closure captures the SelectionManager.
 *
 * Every step is guarded. If a Compose upgrade moves any of it, Ctrl+A quietly
 * does nothing — selection by mouse and Ctrl+C keep working — rather than
 * crashing the app. Re-check this after upgrading Compose.
 */
internal class SelectAllHandle {
    var registrar: Any? = null

    /** @return true if everything on the screen is now selected. */
    fun selectAll(): Boolean {
        val r = registrar ?: return false
        return runCatching {
            val cb = r.javaClass.getMethod("getOnSelectionUpdateSelectAll\$foundation").invoke(r) ?: return false
            val manager = findManager(cb) ?: return false
            manager.javaClass.getMethod("selectAll\$foundation").invoke(manager)
            true
        }.getOrDefault(false)
    }

    private fun findManager(o: Any): Any? {
        var c: Class<*>? = o.javaClass
        while (c != null && c != Any::class.java) {
            for (f in c.declaredFields) {
                val v = runCatching { f.isAccessible = true; f.get(o) }.getOrNull() ?: continue
                if (v.javaClass.name == MANAGER) return v
            }
            c = c.superclass
        }
        return null
    }

    private companion object {
        const val MANAGER = "androidx.compose.foundation.text.selection.SelectionManager"
    }
}

@Suppress("UNCHECKED_CAST")
private val localRegistrar: CompositionLocal<Any?>? = runCatching {
    Class.forName("androidx.compose.foundation.text.selection.SelectionRegistrarKt")
        .getMethod("getLocalSelectionRegistrar")
        .invoke(null) as CompositionLocal<Any?>
}.getOrNull()

/** Place inside the SelectionContainer: hands its registrar to [handle]. */
@Composable
internal fun CaptureSelectionRegistrar(handle: SelectAllHandle) {
    val registrar = localRegistrar?.current
    SideEffect { handle.registrar = registrar }
}
