package com.blanktick.desktop.remediate

import com.blanktick.core.model.Category
import com.blanktick.core.model.Finding
import com.blanktick.core.model.Severity
import com.blanktick.desktop.ui.assistantPrompt
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class AssistantPromptTest {

    private val f = Finding(
        "DSK-AI-003", Category.DATA_EXPOSURE, Severity.MEDIUM,
        "An API key is stored in plain text", "Found in settings.json.", "Move it to a credential store.",
        subjectId = "C:\\x\\settings.json"
    )

    @Test
    fun `a finding with no fix becomes a prompt that points the assistant at this machine`() {
        val p = assistantPrompt(f)
        assertTrue(p.contains("no one-click fix"))
        assertTrue(p.contains(f.key))
        assertTrue(p.contains(f.remediation))
        assertTrue(p.contains("blanktick_scan") && p.contains("blanktick_fix_preview"))
        assertTrue(p.contains("how to undo"))
        assertFalse(p.contains("It tried"))
    }

    @Test
    fun `a failed fix carries the fix and the reason into the prompt`() {
        val r = FixResult(FixStatus.FAILED, "Stopped: Access is denied", "smb1-off", Target.of(f))
        val p = assistantPrompt(f, r)
        assertTrue(p.contains("could not fix it"))
        assertTrue(p.contains("Turn off SMBv1"))
        assertTrue(p.contains("Access is denied"))
    }
}
