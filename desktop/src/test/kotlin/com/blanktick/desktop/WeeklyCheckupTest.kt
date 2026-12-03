package com.blanktick.desktop

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class WeeklyCheckupTest {

    @Test
    fun `the first check-up announces nothing, later ones only what is new`() {
        assertEquals(0, WeeklyCheckup.newProblems(null, setOf("a", "b")))
        assertEquals(0, WeeklyCheckup.newProblems(setOf("a", "b"), setOf("a")), "a fixed problem is not news")
        assertEquals(1, WeeklyCheckup.newProblems(setOf("a"), setOf("a", "c")))
    }

    @Test
    fun `a source checkout cannot register the task, and says why`() {
        // Tests run under java.exe, never Blanktick.exe.
        assertNull(WeeklyCheckup.installedExe())
        val why = WeeklyCheckup.register()
        assertEquals(true, why?.contains("installed Blanktick app"))
    }
}
