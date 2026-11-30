// Writes one question file and one label per question for run.sh.
//   node prepare.cjs <repo> <out-dir> <first-id> <last-id>
"use strict";
const fs = require("fs");
const path = require("path");

const [repo, out, first, last] = process.argv.slice(2);
const { questions } = JSON.parse(fs.readFileSync(path.join(repo, "deploy/eval/questions.json"), "utf8"));

for (const q of questions) {
    if (q.id < first || q.id > last) continue;

    const text = q.question.startsWith("@file:")
        ? "Analyse these email headers:\n\n" + fs.readFileSync(path.join(repo, q.question.slice("@file:".length)), "utf8")
        : q.question;
    const label = (q.label ?? q.question).replace(/\s+/g, " ");

    fs.writeFileSync(path.join(out, `q${q.id}.txt`), text);
    fs.writeFileSync(path.join(out, `q${q.id}.label`), label.length > 160 ? label.slice(0, 159) + "…" : label);
}
