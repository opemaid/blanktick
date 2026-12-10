package com.blanktick.desktop.remediate

import java.awt.BorderLayout
import java.awt.FlowLayout
import java.awt.GraphicsEnvironment
import java.awt.event.WindowAdapter
import java.awt.event.WindowEvent
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import javax.swing.BorderFactory
import javax.swing.JButton
import javax.swing.JFrame
import javax.swing.JLabel
import javax.swing.JPanel
import javax.swing.SwingUtilities

/**
 * The window a person sees when an AI assistant asks for a fix that needs
 * administrator rights.
 *
 * ## Why it exists
 *
 * Measured on Windows 11: an elevation requested by a windowless background
 * process (which is what `Blanktick --mcp` is, launched by Claude Desktop or
 * another client) does not put the UAC prompt on screen. Windows flashes a
 * shield in the taskbar instead and gives up after about two minutes, so the
 * fix looked "declined" when nobody ever saw it.
 *
 * Clicking Approve here makes this process the foreground one, with fresh user
 * input, and the elevated PowerShell it starts next inherits the right to show
 * UAC in front, the same way it does when the person presses Fix in the app.
 *
 * It is also a plain consent step: the assistant asked, the person says yes,
 * then Windows asks again for admin. Declining, closing the window, or two
 * minutes without an answer all mean no, and nothing runs.
 */
object AiApproval {

    const val TIMEOUT_SECONDS = 120L

    enum class Answer { APPROVED, DECLINED, TIMED_OUT, NO_DISPLAY }

    fun ask(fix: Fix, t: Target, undo: Boolean = false, timeoutSeconds: Long = TIMEOUT_SECONDS): Answer {
        if (GraphicsEnvironment.isHeadless()) return Answer.NO_DISPLAY
        val answer = CompletableFuture<Answer>()
        var frame: JFrame? = null

        SwingUtilities.invokeLater {
            val f = JFrame(if (undo) "Blanktick: approve an undo" else "Blanktick: approve a fix")
            frame = f
            f.defaultCloseOperation = JFrame.DISPOSE_ON_CLOSE
            f.isAlwaysOnTop = true
            f.addWindowListener(object : WindowAdapter() {
                override fun windowClosed(e: WindowEvent) { answer.complete(Answer.DECLINED) }
            })

            val text = buildString {
                append("<html><body style='width:380px;font-family:sans-serif'>")
                append("<p style='font-size:13px'><b>An AI assistant wants to ")
                append(if (undo) "undo" else "apply")
                append(" a fix on this computer.</b></p><br>")
                append("<p><b>").append(esc(fix.title)).append("</b></p>")
                append("<p>For: ").append(esc(t.title.ifBlank { t.key })).append("</p><br>")
                append("<p>").append(esc(fix.whatChanges)).append("</p>")
                fix.sideEffects?.let { append("<br><p><b>Side effects:</b> ").append(esc(it)).append("</p>") }
                append("<br><p>It needs administrator rights, so after you approve, Windows will ask too. ")
                append(if (fix.reversible) "It can be undone from Recent fixes." else "It cannot be undone: " + esc(fix.notReversibleWhy ?: ""))
                append("</p><br><p style='color:#555'>No answer in two minutes means no.</p></body></html>")
            }
            val label = JLabel(text).apply { border = BorderFactory.createEmptyBorder(16, 18, 8, 18) }
            val approve = JButton(if (undo) "Approve undo" else "Approve fix").apply {
                addActionListener { answer.complete(Answer.APPROVED); f.dispose() }
            }
            val decline = JButton("Decline").apply {
                addActionListener { answer.complete(Answer.DECLINED); f.dispose() }
            }
            val buttons = JPanel(FlowLayout(FlowLayout.RIGHT)).apply {
                border = BorderFactory.createEmptyBorder(0, 12, 12, 12)
                add(decline); add(approve)
            }
            f.contentPane.add(label, BorderLayout.CENTER)
            f.contentPane.add(buttons, BorderLayout.SOUTH)
            f.rootPane.defaultButton = decline // Enter never approves by accident
            f.pack()
            f.setLocationRelativeTo(null)
            f.isVisible = true
            f.toFront()
            f.requestFocus()
        }

        return try {
            answer.get(timeoutSeconds, TimeUnit.SECONDS)
        } catch (_: java.util.concurrent.TimeoutException) {
            SwingUtilities.invokeLater { frame?.dispose() }
            Answer.TIMED_OUT
        } catch (_: Exception) {
            SwingUtilities.invokeLater { frame?.dispose() }
            Answer.DECLINED
        }
    }

    private fun esc(s: String) = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
}
