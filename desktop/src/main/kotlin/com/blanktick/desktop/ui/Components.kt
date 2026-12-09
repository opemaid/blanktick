package com.blanktick.desktop.ui

import androidx.compose.foundation.text.selection.DisableSelection
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.VerticalScrollbar
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.rememberScrollbarAdapter
import androidx.compose.foundation.verticalScroll
import androidx.compose.ui.unit.Dp
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsFocusedAsState
import androidx.compose.foundation.interaction.collectIsHoveredAsState
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.clickable
import androidx.compose.foundation.hoverable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.pointer.PointerIcon
import androidx.compose.ui.input.pointer.pointerHoverIcon
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.blanktick.core.model.ScoredFinding
import com.blanktick.core.model.Severity
import com.blanktick.core.rules.OwaspAi

/**
 * Shared surfaces.
 *
 * Visually identical to the Android app by construction — both read the same
 * generated [BlanktickTokens] — but built for a pointer and a wide window rather than
 * a thumb and a narrow one.
 */

// ------------------------------------------------------------------ elevation

/**
 * DD-13's "very soft diffused ambient shadow", applied.
 *
 * `Modifier.shadow` with an explicit ambient/spot pair rather than
 * `Surface(shadowElevation =)`, which draws a tight grey Material shadow — the
 * harsh drop shadow DD-13 rejects by name.
 *
 * On dark this is a no-op: a shadow is invisible on `#0C0E0D` at any alpha, so
 * dark separates planes with a hairline border and a lit top edge instead. That
 * is the practical meaning of "a first-class theme, not an inversion".
 */
@Composable
fun Modifier.blanktickElevation(
    spec: BlanktickTokens.ShadowSpec,
    shape: RoundedCornerShape
): Modifier {
    val c = LocalBlanktickColors.current
    return if (c.isDark) {
        this.border(1.dp, c.hairline, shape)
    } else {
        this.shadow(
            elevation = spec.dp,
            shape = shape,
            clip = false,
            ambientColor = spec.ambient,
            spotColor = spec.spot
        )
    }
}

// ---------------------------------------------------------------- interaction

/**
 * Pointer affordances, and the reason they are hand-rolled.
 *
 * Compose's default `LocalIndication` is `DefaultDebugIndication`, which draws
 * **the same** black 10% rectangle for hover and for focus — so a keyboard user
 * cannot locate focus while a mouse is on screen, and on dark the wash is
 * invisible against `surfaceSunk`. It also draws outside `Surface`'s clip layer,
 * putting a hard-cornered grey rectangle under a rounded pill.
 *
 * So indication is switched off and replaced with two channels that cannot be
 * confused: **hover is a fill, focus is an outline.**
 */
@Composable
fun Modifier.interactive(
    shape: RoundedCornerShape,
    enabled: Boolean = true,
    onClick: () -> Unit
): Modifier {
    val c = LocalBlanktickColors.current
    val source = remember { MutableInteractionSource() }
    val focused by source.collectIsFocusedAsState()

    return this
        .clickable(
            interactionSource = source,
            indication = null,
            enabled = enabled,
            onClick = onClick
        )
        .then(if (focused) Modifier.border(2.dp, c.focus, shape) else Modifier)
        .pointerHoverIcon(if (enabled) PointerIcon.Hand else PointerIcon.Default)
}

/** Tracks hover without consuming clicks, for surfaces that tint on hover. */
@Composable
fun rememberHoverState(): Pair<MutableInteractionSource, Boolean> {
    val source = remember { MutableInteractionSource() }
    val hovered by source.collectIsHoveredAsState()
    return source to hovered
}

// ----------------------------------------------------------------- primitives

/**
 * A full-height scrolling column with a real, draggable scrollbar.
 *
 * Compose Desktop's verticalScroll moves with the mouse wheel but draws no
 * scrollbar, so a screen taller than the window looks stuck — nothing to grab,
 * no cue that more is below, and the bottom (a Copy button, "Scan again") feels
 * unreachable. Every scrolling screen uses this so the scrollbar is always
 * present and the whole screen is always reachable.
 */
@Composable
fun ScrollableColumn(
    modifier: Modifier = Modifier,
    padding: Dp = 40.dp,
    spacing: Dp = 16.dp,
    content: @Composable ColumnScope.() -> Unit
) {
    val scroll = rememberScrollState()
    Box(modifier.fillMaxSize()) {
        Column(
            Modifier.fillMaxSize().verticalScroll(scroll).padding(padding),
            verticalArrangement = Arrangement.spacedBy(spacing),
            content = content
        )
        VerticalScrollbar(
            adapter = rememberScrollbarAdapter(scroll),
            modifier = Modifier.align(Alignment.CenterEnd).fillMaxHeight()
        )
    }
}

@Composable
fun SectionHeader(title: String, trailing: String? = null) {
    val c = LocalBlanktickColors.current
    Row(
        Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.Bottom
    ) {
        Text(
            title,
            // titleLarge, not bodyLarge: a section header and a finding title were
            // both 16sp one weight apart, which is not a hierarchy.
            style = MaterialTheme.typography.titleLarge,
            color = c.ink,
            modifier = Modifier.semantics { heading() }
        )
        trailing?.let {
            Text(it, style = MaterialTheme.typography.bodyMedium, color = c.inkFaint)
        }
    }
}

/**
 * Meta-commentary about the scan — never a finding.
 *
 * Deliberately *not* card-shaped. It previously used the same surface, radius
 * and width as a `FindingCard`, so the "this build ships placeholder data"
 * caveat wore the costume of a finding and was the largest slab on the screen.
 * Flat, hairline-bordered, one radius step down.
 */
@Composable
fun Notice(text: String) {
    val c = LocalBlanktickColors.current
    val shape = RoundedCornerShape(BlanktickTokens.Radius.md)
    Box(
        Modifier
            .fillMaxWidth()
            .border(1.dp, c.hairline, shape)
    ) {
        Text(
            text,
            style = MaterialTheme.typography.bodyLarge,
            color = c.inkMuted,
            modifier = Modifier.padding(horizontal = 20.dp, vertical = 16.dp)
        )
    }
}

@Composable
fun Card(
    elevation: BlanktickTokens.ShadowSpec = BlanktickTokens.Elevation.rest,
    content: @Composable () -> Unit
) {
    val c = LocalBlanktickColors.current
    val shape = RoundedCornerShape(BlanktickTokens.Radius.lg)
    Surface(
        color = c.surface,
        shape = shape,
        modifier = Modifier.fillMaxWidth().blanktickElevation(elevation, shape)
    ) {
        Column(
            Modifier.padding(horizontal = 20.dp, vertical = 16.dp),
            verticalArrangement = Arrangement.spacedBy(BlanktickTokens.Space.s2)
        ) {
            content()
        }
    }
}

/**
 * The double bezel (DD-13).
 *
 * A `surfaceSunk` tray at `Radius.shell` holding a `paper` core at
 * `Radius.core`, separated by exactly `Radius.shellPad`. The three tokens were
 * generated for this and used nowhere: `core == shell - shellPad` is asserted in
 * `check_tokens.py`, which is what keeps the curves parallel rather than merely
 * claiming they are.
 */
@Composable
fun Bezel(
    modifier: Modifier = Modifier,
    content: @Composable () -> Unit
) {
    val c = LocalBlanktickColors.current
    Box(
        modifier
            .background(c.surfaceSunk, RoundedCornerShape(BlanktickTokens.Radius.shell))
            .padding(BlanktickTokens.Radius.shellPad)
    ) {
        Box(
            Modifier
                .background(c.paper, RoundedCornerShape(BlanktickTokens.Radius.core))
                .then(
                    if (c.isDark) {
                        Modifier.border(
                            1.dp,
                            BlanktickTokens.Elevation.innerTopDark,
                            RoundedCornerShape(BlanktickTokens.Radius.core)
                        )
                    } else {
                        Modifier
                    }
                )
        ) { content() }
    }
}

// -------------------------------------------------------------------- buttons

@Composable
fun PrimaryButton(label: String, enabled: Boolean = true, onClick: () -> Unit) {
    val c = LocalBlanktickColors.current
    val shape = RoundedCornerShape(BlanktickTokens.Radius.sm)
    val (source, hovered) = rememberHoverState()
    val pressed by source.collectIsPressedAsState()

    // Disabled was drawn identically to enabled — a solid ink pill on an empty
    // form read as "press me" and then did nothing. Found by visual test.
    //
    // The site's CTA: brand kelp with paper text (9.34:1), deepening on hover,
    // in BOTH themes. Not c.kelp, which on dark is the light mint pass colour
    // and would put paper text at ~2:1.
    Surface(
        color = when {
            !enabled -> c.surfaceSunk
            hovered -> BlanktickTokens.Brand.kelpDeep
            else -> BlanktickTokens.Brand.kelp
        },
        contentColor = c.paper,
        shape = shape,
        modifier = Modifier
            .hoverable(source, enabled)
            .heightIn(min = 48.dp)
            .interactive(shape, enabled, onClick)
    ) { DisableSelection {
        Box(
            Modifier.padding(horizontal = 28.dp, vertical = 14.dp),
            contentAlignment = Alignment.Center
        ) {
            Text(
                label,
                style = MaterialTheme.typography.titleMedium,
                color = when {
                    !enabled -> c.inkFaint
                    pressed -> BlanktickTokens.Light.paper.copy(alpha = 0.85f)
                    else -> BlanktickTokens.Light.paper
                }
            )
        }
    }}
}

@Composable
fun SecondaryButton(label: String, enabled: Boolean = true, onClick: () -> Unit) {
    val c = LocalBlanktickColors.current
    val shape = RoundedCornerShape(BlanktickTokens.Radius.sm)
    val (source, hovered) = rememberHoverState()

    Surface(
        color = if (hovered && enabled) c.surfaceSunk else Color.Transparent,
        shape = shape,
        border = androidx.compose.foundation.BorderStroke(1.dp, c.hairline),
        modifier = Modifier
            .hoverable(source, enabled)
            .heightIn(min = 48.dp)
            .interactive(shape, enabled, onClick)
    ) { DisableSelection {
        Box(
            Modifier.padding(horizontal = 24.dp, vertical = 14.dp),
            contentAlignment = Alignment.Center
        ) {
            Text(
                label,
                style = MaterialTheme.typography.bodyLarge,
                color = if (enabled) c.ink else c.inkFaint
            )
        }
    }}
}

// --------------------------------------------------------------- finding card

/**
 * One finding.
 *
 * The coloured rail is decorative only: everything it carries is also in the
 * glyph and the label beside it (DD-03), so the card is complete in greyscale
 * and to a screen reader.
 *
 * ## Two bugs this rewrite fixes
 *
 * 1. **The rail did not render at all.** It was `Modifier.width(3.dp)
 *    .fillMaxSize()` inside a `Row` inside a `LazyColumn`, where the incoming
 *    `maxHeight` is `Constraints.Infinity` — Compose's fill modifiers no-op on
 *    an unbounded axis, so it measured 3dp x 0dp. Confirmed by sampling the
 *    rendered screenshot: not one pixel of severity colour on the card edge.
 *    `height(IntrinsicSize.Min)` on the Row bounds the axis and makes
 *    `fillMaxHeight` meaningful.
 * 2. **Detail and remediation rendered at 13.3sp.** DD-09 says finding body text
 *    never goes below base size, and names shrinking it to fit more findings as
 *    the temptation to refuse. They are `bodyLarge` (16sp) now.
 */
/**
 * @param onClick when set, the card shows a "View rule in policy" link.
 *
 * The text is ALWAYS selectable. It used to be the other way round: the whole
 * card was the link, and because a SelectionContainer consumes the press a
 * click needs, every linked card (the dashboard, Threats) could not be copied
 * from at all. People need to paste a finding into a search, a ticket or an
 * assistant, so the link is its own target now, and a Copy button takes the
 * whole finding in one go.
 */
@Composable
fun FindingCard(scored: ScoredFinding, onClick: (() -> Unit)? = null) {
    val c = LocalBlanktickColors.current
    val f = scored.finding
    val severityColor = c.forSeverity(f.severity)
    val shape = RoundedCornerShape(BlanktickTokens.Radius.lg)
    val clip = androidx.compose.ui.platform.LocalClipboardManager.current
    var copied by androidx.compose.runtime.remember(f.key) { androidx.compose.runtime.mutableStateOf(false) }

    val (source, hovered) = rememberHoverState()
    val lift by animateDpAsState(
        targetValue = if (hovered) 2.dp else 0.dp,
        animationSpec = tween(BlanktickTokens.Motion.FAST_MS, easing = BlanktickTokens.Motion.SPRING),
        label = "lift"
    )

    Surface(
        color = c.surface,
        shape = shape,
        modifier = Modifier
            .fillMaxWidth()
            .hoverable(source)
            .blanktickElevation(
                if (hovered) BlanktickTokens.Elevation.raised else BlanktickTokens.Elevation.rest,
                shape
            )
            .padding(bottom = lift)
    ) {
        // IntrinsicSize.Min bounds the height so the rail can fill it.
        Row(Modifier.height(IntrinsicSize.Min)) {
            Box(
                Modifier
                    .width(4.dp)
                    .fillMaxHeight()
                    .background(
                        severityColor,
                        RoundedCornerShape(topStart = BlanktickTokens.Radius.lg, bottomStart = BlanktickTokens.Radius.lg)
                    )
            )
            Column(
                Modifier.padding(horizontal = 20.dp, vertical = 16.dp),
                verticalArrangement = Arrangement.spacedBy(BlanktickTokens.Space.s2)
            ) {
                SelectionContainer {
                    Column(verticalArrangement = Arrangement.spacedBy(BlanktickTokens.Space.s2)) {
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                            SeverityChip(f.severity)
                            if (scored.deduction > 0) {
                                Text("−${scored.deduction}", style = LedgerNumberStyle, color = c.inkMuted)
                            }
                        }
                        Text(
                            f.title,
                            style = MaterialTheme.typography.bodyLarge,
                            fontWeight = FontWeight.SemiBold,
                            color = c.ink
                        )
                        Text(f.detail, style = MaterialTheme.typography.bodyLarge, color = c.inkMuted)
                        Text(
                            f.remediation,
                            style = MaterialTheme.typography.bodyLarge,
                            color = c.kelp,
                            fontWeight = FontWeight.SemiBold
                        )
                        OwaspAi.label(f.ruleId)?.let {
                            Text("OWASP: $it", style = MaterialTheme.typography.bodySmall, color = c.inkFaint)
                        }
                    }
                }
                FixBar(f)
                Row(
                    horizontalArrangement = Arrangement.spacedBy(BlanktickTokens.Space.s3),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    TextLink(if (copied) "Copied" else "Copy") {
                        clip.setText(
                            androidx.compose.ui.text.AnnotatedString(
                                "${f.title} [${f.key}, ${f.severity}]\n\n${f.detail}\n\nWhat to do: ${f.remediation}" +
                                    (OwaspAi.label(f.ruleId)?.let { "\n\nOWASP: $it" } ?: "")
                            )
                        )
                        copied = true
                    }
                    if (onClick != null) TextLink("View rule in policy →", onClick)
                }
            }
        }
    }
}

/** A small clickable label, for secondary actions that should not look like buttons. */
@Composable
private fun TextLink(label: String, onClick: () -> Unit) {
    val c = LocalBlanktickColors.current
    val shape = RoundedCornerShape(BlanktickTokens.Radius.sm)
    val (source, hovered) = rememberHoverState()
    DisableSelection { Text(
        label,
        style = MaterialTheme.typography.labelMedium,
        color = if (hovered) c.kelp else c.inkFaint,
        modifier = Modifier
            .hoverable(source)
            .interactive(shape, onClick = onClick)
            .padding(vertical = 6.dp, horizontal = 2.dp)
    ) }
}

/**
 * Severity as glyph + label + colour, in that order of importance (DD-03).
 *
 * The glyph is a separate `Text` with semantics cleared, so a screen reader
 * announces "MEDIUM" rather than "black square, MEDIUM". It was previously
 * concatenated into the label string, which put punctuation noise into the
 * audio channel and rendered the whole chip at 11.1sp — the smallest type in a
 * product whose severity model puts the label first.
 */
@Composable
private fun SeverityChip(severity: Severity) {
    val c = LocalBlanktickColors.current
    val tone = c.forSeverity(severity)
    Row(
        horizontalArrangement = Arrangement.spacedBy(BlanktickTokens.Space.s2),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            severityGlyph(severity),
            color = tone,
            style = MaterialTheme.typography.bodyMedium,
            modifier = Modifier.clearAndSetSemantics { }
        )
        Text(
            severityLabel(severity),
            style = MaterialTheme.typography.bodyMedium,
            fontWeight = FontWeight.Bold,
            color = tone
        )
    }
}

// ------------------------------------------------------------------- ledger

@Composable
fun KeyValueRow(label: String, value: String, valueColor: Color? = null, mono: Boolean = false) {
    val c = LocalBlanktickColors.current
    Row(
        Modifier.fillMaxWidth().heightIn(min = BlanktickTokens.MinPointerTarget),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            label,
            style = MaterialTheme.typography.bodyLarge,
            color = c.inkMuted,
            modifier = Modifier.weight(1f)
        )
        Spacer(Modifier.size(BlanktickTokens.Space.s3))
        Text(
            value,
            style = if (mono) LedgerNumberStyle else MaterialTheme.typography.bodyLarge,
            color = valueColor ?: c.ink
        )
    }
}

@Composable
fun Hairline() {
    HorizontalDivider(color = LocalBlanktickColors.current.hairline)
}
