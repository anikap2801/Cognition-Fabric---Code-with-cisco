# -*- coding: utf-8 -*-
"""Revise the answers in Template_Phase1_Answers.docx: delete existing answer
paragraphs (keeping title/headers/prompts) and insert strengthened answers."""
import copy
from docx import Document
from docx.shared import Pt
from docx.oxml.ns import qn
from docx.text.paragraph import Paragraph

PATH = r"c:\Users\ASUS\Downloads\cisco_gold\Template_Phase1_Answers.docx"
import os
OUT = PATH if not os.path.exists(PATH) else PATH  # overwrite if unlocked

KEEP_PREFIXES = (
    "Phase 1 Submission Template",
    "Team name:",
    "Did you use AI tools?",
    "Answer 1:", "Answer 2:", "Answer 3:", "Answer 4:", "Answer 5:",
    "How did you design your protocol",
    "When Agent 1 and Agent 2 hit an optimization impasse",
    "What are the primary confidentiality",
    "Include brief code snippets",
    "If AI tools were used, disclose",
)

PROMPT_PREFIXES = [
    "How did you design your protocol",
    "When Agent 1 and Agent 2 hit an optimization impasse",
    "What are the primary confidentiality",
    "Include brief code snippets",
    "If AI tools were used, disclose",
]

A1 = [
    ("p", "We started from one question: what actually needs to cross the wire? "
     "An agent's intent is really just where it wants to operate, so we decided "
     "to send that operating point directly instead of the conversation that "
     "produced it."),
    ("p", "We weighed the usual options. Plain text and JSON are easy to read "
     "and debug, but they balloon fast and a running prompt history grows "
     "without bound. CBOR trims JSON a little yet stays schemaless. FlatBuffers "
     "gives zero-copy reads at the cost of a heavier payload. Knowledge graphs "
     "and ontologies carry rich meaning but are painful to serialize, parse, and "
     "version. Raw embeddings are tiny but opaque and tied to one model, so two "
     "different agents can't reliably read each other's vectors. Protocol "
     "Buffers struck the balance we wanted: small binary frames, a versioned "
     "schema, cross-language support, and cheap parsing."),
    ("p", "So intent becomes a fixed-schema state vector on a shared, versioned "
     "dimension space (NET_V1 = inspection_depth, encryption, batching, "
     "sampling), each axis a normalized [0,1] value both sides already "
     "understand. The frame carries a dim_space id (to reject mismatched "
     "schemas), an agent id, a priority for arbitration, a low/high band per "
     "dimension, a per-proposal utility, and a SHA-256 commitment. In numbers, a "
     "public profile is 36 bytes - 68 on the wire once you add its 32-byte "
     "commitment - and a proposal about 25 bytes; a whole seven-message "
     "handshake came to 292 bytes in our run, versus roughly 3.3 KB for an "
     "equivalent JSON prompt exchange, or about a 91% saving. Because the "
     "payload is O(dimensions), it never grows with how much thinking each agent "
     "did privately. Meaning survives because both sides already agree on what "
     "the axes mean, so the same vector reads the same way everywhere and there "
     "are no 'hallucinated boundaries' to argue over."),
]

A2 = [
    ("p", "The hard part here isn't picking a clever algorithm; it's guaranteeing "
     "the two agents ever stop arguing. We wanted three things: it always ends, "
     "it's fair, and it gives the same answer every time."),
    ("p", "A few options came off the table early. Free-form negotiation and rule "
     "engines are flexible but can loop forever or turn brittle. Voting and "
     "Raft/Paxos-style consensus are built for many nodes; for a two-party "
     "disagreement they're overkill and don't really converge on a compromise. A "
     "plain weighted sum is simple but can quietly starve one side. So we "
     "combined three small ideas, each covering a different failure."),
    ("p", "First, weighted-priority convergence. Both agents work out their best "
     "point inside the shared feasible box; we start at the initiator's optimum "
     "and, every round, nudge the point halfway toward whichever agent is "
     "currently less happy. That step is a contraction on a convex box, so the "
     "gap provably shrinks and the minimum satisfaction keeps climbing - in our "
     "run both sides were satisfied after two rounds (0.86 / 0.88). Second, a "
     "hard cap of eight rounds: even if something pathological happens, the loop "
     "simply cannot run forever. Third, a deterministic maximin tie-break - if "
     "the cap is ever hit without agreement, we take the visited point that "
     "maximizes the minimum utility, breaking ties by the lower agent id."),
    ("p", "Why we trust it: the loop is bounded and the arithmetic can't cycle, "
     "so it always terminates; identical inputs give the same, auditable result; "
     "and maximin keeps things fair without letting priority bully the weaker "
     "agent. Edge cases fall out cleanly too - no overlapping box aborts "
     "deterministically, identical goals accept immediately, and a stalling "
     "agent just hits the cap. And because every decision is a number comparison "
     "on vectors, there's no free-text channel left to spiral on."),
]

A3 = [
    ("p", "The awkward truth is that the negotiation itself is where the leaks "
     "happen. The moment an agent hands over its real objective or exact "
     "thresholds, it's also giving away its strategy (true priorities and ideal "
     "point), its infrastructure posture (latency budgets, inspection depth), "
     "and any reasoning that hints at how the model behaves. Worse, an attacker "
     "can fingerprint or invert the model, because every counter-proposal is a "
     "free query into its utility function. On top of that sit the usual network "
     "worries: eavesdropping, tampering, replay, and impersonation."),
    ("p", "Our first and biggest defence is simply not having anything extra to "
     "leak. Intent is a fixed vector, so there's no free text, no reasoning "
     "trace, and no history riding along. An agent never sends its utility "
     "model; all it publishes is a set of coarse, bucketed ranges - widened "
     "outward so the exact limit can't be reverse-engineered - plus a single "
     "satisfaction score per proposal. The ideal point, the weights, and the "
     "hard floors stay at home."),
    ("p", "On top of that we add lightweight crypto. The session runs over mTLS, "
     "handling confidentiality and stopping eavesdropping and tampering. At "
     "advertise time each agent sends a SHA-256 commitment, H(salt || ideal || "
     "weights || hard_limits); it pins the agent to a private model without "
     "revealing it, and the salt opens only if someone later audits the "
     "exchange. Every message carries a fresh nonce and session id, and we hash "
     "the whole ordered transcript, which kills replay and proves nothing was "
     "altered. Signed capability tokens with challenge-response confirm who's on "
     "the other end, so impersonation fails. And if we ever needed to prove a "
     "value sits in a band without showing it, a zero-knowledge range proof "
     "drops right in."),
    ("p", "Finally, policy. Attribute-based tokens decide who is even allowed to "
     "negotiate, each dimension is tagged public/ranged/committed/private, and "
     "the shared dimension contract fixes the vocabulary so no one can fish for "
     "fields outside it. Together, the two agents agree on a joint operating "
     "point while keeping their business logic, thresholds, reasoning, and model "
     "internals to themselves - cheap enough to live inside a network protocol."),
]

A4 = [
    ("p", "Here is one real run of the prototype, start to finish (python -m "
     "csp.simulate). Agent A optimizes for throughput, Agent B for security, and "
     "they share the dimension space NET_V1 = [inspection_depth, encryption, "
     "batching, sampling], all normalized to [0,1]."),
    ("p", "STAGE 1 - INITIAL STATES (private; never sent):"),
    ("code",
     "A (throughput): ideal=[0.10,0.20,0.95,0.10] w=[.35,.15,.35,.15]\n"
     "                hard=[.05-.60,.10-.70,.40-1.0,.05-.50] prio=2 accept>=.80\n"
     "B (security):   ideal=[0.90,0.85,0.30,0.80] w=[.40,.25,.10,.25]\n"
     "                hard=[.40-1.0,.50-1.0,.00-.80,.35-1.0] prio=3 accept>=.80"),
    ("p", "STAGE 2 - DISCOVERY + CAPABILITY EXCHANGE (ADVERTISE). Each agent "
     "announces itself on the shared bus/registry, checks dim_space match, and "
     "sends only coarse bands + a commitment hash (~68 bytes each: a 36-byte "
     "profile plus a 32-byte commitment):"),
    ("code",
     '{ "type":"ADVERTISE","agent":"A","dim_space":"NET_V1","nonce":"a91f",\n'
     '  "lo":[0.0,0.0,0.4,0.0],"hi":[0.6,0.8,1.0,0.6],\n'
     '  "commitment":"f3fb00c9912f...","priority":2 }\n'
     '{ "type":"ADVERTISE","agent":"B","dim_space":"NET_V1","nonce":"7c02",\n'
     '  "lo":[0.4,0.4,0.0,0.3],"hi":[1.0,1.0,0.8,1.0],\n'
     '  "commitment":"16adc7f7577d...","priority":3 }'),
    ("p", "STAGE 3 - CONFLICT DETECTION. Feasible box = intersection, taken per "
     "dimension as [max(loA,loB) .. min(hiA,hiB)]: max([0,0,.4,0],[.4,.4,0,.3]) "
     "= [.4,.4,.4,.3] and min([.6,.8,1,.6],[1,1,.8,1]) = [.6,.8,.8,.6], so box = "
     "[.40-.60, .40-.80, .40-.80, .30-.60]. Non-empty but the agents' ideals "
     "fall on opposite corners -> conflict; negotiate."),
    ("p", "STAGE 4 - INTENT EXCHANGE + NEGOTIATION (PROPOSE / COUNTER; only the "
     "point + scalar utility cross the wire):"),
    ("code",
     '{ "type":"PROPOSE","agent":"A","round":1,\n'
     '  "point":[0.40,0.40,0.80,0.30],"utility":0.949 }\n'
     '{ "type":"PROPOSE","agent":"B","round":1,\n'
     '  "point":[0.40,0.40,0.80,0.30],"utility":0.762 }  // B lags (<0.80)\n'
     '{ "type":"COUNTER","agent":"A","round":2,\n'
     '  "point":[0.50,0.60,0.60,0.45],"utility":0.859 }\n'
     '{ "type":"COUNTER","agent":"B","round":2,\n'
     '  "point":[0.50,0.60,0.60,0.45],"utility":0.881 }  // both >= 0.80'),
    ("p", "In round 1, A opens at its own optimum: great for A (0.949) but B "
     "only reaches 0.762, below its 0.80 bar. The engine sees B is the unhappy "
     "one and slides the point halfway toward B's optimum. By round 2 the point "
     "gives A=0.859 and B=0.881, so both clear 0.80 and they commit."),
    ("p", "STAGE 5 - CONFLICT RESOLUTION + SHARED INTENT (COMMIT):"),
    ("code",
     '{ "type":"COMMIT",\n'
     '  "shared_intent":{"inspection_depth":0.50,"encryption":0.60,\n'
     '                   "batching":0.60,"sampling":0.45},\n'
     '  "u_A":0.859,"u_B":0.881,"rounds":2,"reason":"mutual-accept",\n'
     '  "transcript_hash":"1b2b4ea64e32d5bb" }'),
    ("code",
     "# core loop (pseudocode)\n"
     "x = optimum(A)                       # initiator opens\n"
     "for r in 1..MAX_ROUNDS:              # hard cap -> always terminates\n"
     "    u_a,u_b = U_A(x),U_B(x)          # each scores locally\n"
     "    if u_a>=tA and u_b>=tB: commit(x); break     # mutual accept\n"
     "    lag = B if u_b<u_a else A\n"
     "    x = x + 0.5*(optimum(lag) - x)   # contraction\n"
     "else: commit(argmax_x min(U_A,U_B))  # deterministic maximin fallback"),
    ("p", "STAGE 6 - FINAL EXECUTION. From here both agents treat the committed "
     "vector as a hard bound on their behavior: the router caps batching at 0.60 "
     "and samples 0.45 of traffic, while the security agent runs inspection at "
     "0.50 with encryption at 0.60. The whole thing took 7 messages and 292 "
     "bytes on the wire - roughly 91% less than a comparable prompt-history "
     "exchange - landed on a point both opposing agents can live with, and left "
     "a hashed transcript for audit, all without either side ever revealing its "
     "private ideal, weights, or thresholds."),
]

A5 = [
    ("p", "Yes, we used an AI coding assistant along the way. It helped us think "
     "out loud and move faster, but the team owns every design decision here - we "
     "reviewed the wording, chose the parameters ourselves, and checked each "
     "number by actually running the prototype. Here is roughly how we used it, "
     "phase by phase."),
    ("p", "During ideation we asked it to help turn the broad 'Internet of "
     "Cognition' brief into something we could actually build in Phase 1: a "
     "tightly scoped handshake between two agents with opposing goals "
     "(throughput vs. security), and a shortlist of sensible ways to represent "
     "intent."),
    ("p", "For the protocol design, we asked it to help shape the Cognition State "
     "Protocol around a compact state vector instead of prompt history, and to "
     "sanity-check our conflict-resolution idea - weighted priority, a hard round "
     "cap, and a maximin tie-break - so that it provably terminates. It also "
     "helped scaffold the ADVERTISE / PROPOSE / COUNTER / COMMIT messages and the "
     "dependency-free Python simulation."),
    ("p", "On the security side we used it as a sounding board to list the "
     "leakage risks we might have missed (business logic, reasoning traces, model "
     "fingerprinting and inversion, replay, impersonation, eavesdropping) and to "
     "pressure-test our minimum-disclosure controls: coarse ranges, SHA-256 "
     "commitments, mTLS, nonces, signed attestations, and a per-field disclosure "
     "policy."),
    ("p", "Finally, for writing, we asked it to help tighten each answer to the "
     "word limits, keep every figure tied to the prototype's real output, and "
     "draft the Question 4 walkthrough. We did not share any proprietary data, "
     "credentials, or third-party confidential material with the tool - only this "
     "hackathon's public problem statement and our own design."),
]

ANSWERS = [A1, A2, A3, A4, A5]


def make_code_run(paragraph, text):
    run = paragraph.add_run(text)
    run.font.name = "Courier New"
    run.font.size = Pt(9)
    rpr = run._element.get_or_add_rPr()
    rf = rpr.find(qn('w:rFonts'))
    if rf is None:
        rf = rpr.makeelement(qn('w:rFonts'), {})
        rpr.append(rf)
    for a in ('w:ascii', 'w:hAnsi', 'w:cs'):
        rf.set(qn(a), "Courier New")


def clear_runs(para):
    for r in list(para.runs):
        r._element.getparent().remove(r._element)


def insert_after(ref_par, blocks):
    anchor = ref_par
    made = []
    for kind, text in blocks:
        new_p = copy.deepcopy(ref_par._p)
        anchor._p.addnext(new_p)
        para = Paragraph(new_p, ref_par._parent)
        clear_runs(para)
        if kind == "code":
            make_code_run(para, text)
        else:
            para.add_run(text)
        anchor = para
        made.append(para)
    return made


def keep(text):
    return any(text.startswith(p) for p in KEEP_PREFIXES)


def main():
    d = Document(PATH)
    # Delete everything that is not a title/header/heading/prompt line.
    for para in list(d.paragraphs):
        if not keep(para.text):
            para._element.getparent().remove(para._element)

    # Insert one blank spacer after each prompt, then the answer, so sections
    # keep breathing room. Re-query after each insert to stay consistent.
    for prefix, blocks in zip(PROMPT_PREFIXES, ANSWERS):
        target = next(p for p in d.paragraphs if p.text.startswith(prefix))
        insert_after(target, blocks)

    candidates = [PATH,
                  PATH.replace(".docx", "_REVISED.docx"),
                  PATH.replace(".docx", "_FINAL.docx")]
    saved = None
    for c in candidates:
        try:
            d.save(c)
            saved = c
            break
        except PermissionError:
            continue
    print("SAVED:", saved or "FAILED - all targets locked; close Word")
    names = ["A1", "A2", "A3", "A4", "A5"]
    for n, blocks in zip(names, ANSWERS):
        wc = sum(len(t.split()) for k, t in blocks if k == "p")
        print(f"{n} prose word count: {wc}")


if __name__ == "__main__":
    main()
