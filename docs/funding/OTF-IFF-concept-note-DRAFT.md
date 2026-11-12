# OTF Internet Freedom Fund — Concept Note (DRAFT, 2026-11-12)

> Draft for Simphiwe to review, edit into his own voice, and submit at
> https://apply.opentech.fund (he creates the account; the email must stay valid
> for the whole funding period). Fields follow OTF's Concept Note Guide, Appendix I,
> in order. OTF publishes no word limits, so keep each answer short.
> **Check before you submit:** every number below matches blanktick.org as of
> 2026-11-12 (92 checks, 75 on Windows, Store build signed by Microsoft). Change
> anything that has moved since.

---

**1. Project title**
Blanktick: an offline, verifiable security checkup for people who can't trust cloud security tools

**2. Describe your project in 1–3 sentences.**
Blanktick is a free, open-source (AGPL-3.0) Windows security checkup that runs
entirely on the device it checks, and its build fails if the code gains the
ability to open a network connection. We want to turn it into a tool that
journalists, activists and human-rights defenders can trust and actually use to
find out whether their computer is configured safely or is being watched,
without handing data about their machine to a vendor.

**3. What problem will your project address?**
People at risk of targeted surveillance are told to "check their device", but
the tools available to them either upload telemetry to a vendor's cloud (and that
vendor can be pressured, breached, or simply ordered to hand data over), or are
command-line hardening scripts that most of them can't use. Mainstream security
dashboards also show a green tick when a check silently failed, which gives false
reassurance at the worst moment. Blanktick tackles both problems. It has no
networking code, so it can't send anything anywhere, and the build checks this on
every release. It also reports a check it couldn't run as *not checked*, never as
a pass. What's missing is the work that would make it dependable for an at-risk
user: signed direct downloads, detection of fileless attacks, fixes mapped to
recognised baselines, an independent review, and translations.

**4. What form will it take?**
Technical Development

**5. Brief overview of activities**
1. **Trustworthy distribution.** Code-sign the direct .msi/.zip downloads (the
   Microsoft Store build is already signed) and publish reproducible-build
   instructions, so anyone can confirm a download matches the public source.
2. **Fileless-attack detection.** Add an AMSI provider to the opt-in live
   sensor, so it can see malicious PowerShell and script payloads, a common route
   for commercial spyware and targeted intrusions. Like the existing taps, it
   stays native-free and passes the no-network build gate.
3. **Baseline mapping and fixes.** Map every Windows check to CIS benchmark
   controls and attach a copy-paste fix, so the user gets "here is how to fix it"
   rather than just a verdict.
4. **Independent security review** of the sensor, the enforcement path (which can
   stop flagged processes) and the no-network guarantee, with the report
   published.
5. **Localisation and user testing.** Translate the app into French, Portuguese
   and Swahili, and run usability sessions with digital-security trainers who
   work with at-risk communities in Africa.

**6. Similar projects, and how this differs or complements them**
- *HardeningKitty, Harden-Windows-Security*: PowerShell hardening scripts. They're
  strong, but built for administrators: command-line only, no GUI, and focused on
  applying settings. Blanktick is a GUI checkup for people without admin skills,
  and it will cite the same CIS controls so the projects complement each other.
- *Apotrope* (2026): a newer offline Windows posture auditor with CIS-mapped
  checks. It's the closest peer. Blanktick differs in three ways: the no-network
  guarantee is enforced by the build, not just promised; "not checkable" is never
  scored as a pass; and it adds a live behaviour sensor and checks on AI-agent and
  MCP configuration.
- *Mobile-forensics tools (e.g. MVT)*: detect spyware traces on phones after the
  fact and need a technical operator. Blanktick covers the Windows desktop and is
  designed for self-service.
- *Commercial antivirus / Windows Security*: cloud-connected by design. Blanktick
  complements rather than replaces them (its whole-PC scan uses Microsoft
  Defender's engine locally).

**7. How long will it take?**
9 months.

**8. How much funding do you need? (USD)**
$60,000. A rough breakdown:
- Developer time: $38,000
- Independent security review: $12,000
- Code-signing certificate and test hardware: $3,000
- Translation and paid user-testing sessions: $7,000

**9. Who would benefit?**
Journalists, activists, human-rights defenders, and the digital-security
trainers and helpdesks who support them. In particular, people in places where
uploading device data to a foreign or local vendor is itself a risk, and people
who need a checkup they can run on an air-gapped or untrusted network.

**10. Where are your intended users located?** (UN M49 regions)
Sub-Saharan Africa (primary), Northern Africa, and global as a secondary audience.

**11. Name**
Simphiwe Damoyi, for K2024164432 (Pty) Ltd, South Africa

**12. Contact email**
sdamoyi@blanktick.org

**13. Why are you the right people?**
I work professionally as a messaging and collaboration specialist at a large
enterprise, with hands-on work in secure web gateway / SSE platforms and Microsoft
365 security. I also do independent vulnerability research: I report security
issues to vendor bug-bounty programmes, including Microsoft's. I designed and
built Blanktick end to end. It's live on the Microsoft Store, the source is
public, and its central design choice (enforce the privacy promise in the build
and never show an unverified pass) comes from seeing at work how often security
dashboards over-reassure people. I'm based in South Africa, close to the users
this work is for.

**14. Proposed start date**
Not applicable (this is not a convening).

---

## Before submitting, check
- [ ] Rewrite in your own words wherever it doesn't sound like you.
- [ ] Q13: add or remove anything about your background, and confirm you're happy
      mentioning bug-bounty work. I left your employer's name out on purpose.
- [ ] Q5: confirm the three languages are the right ones.
- [ ] Q8: adjust the split if you know real quotes (e.g. for a security review).
- [ ] Make sure OFAC rules don't apply to you (South Africa is not sanctioned).
