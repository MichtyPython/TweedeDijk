# TweedeDijk

Private group site on GitHub Pages: https://michtypython.github.io/TweedeDijk/

Tabs: **Documenten** (PDFs with Claude summaries and notes), **To-do**, **Constructie**,
**Onkosten** (receipts and invoices, read by Claude), **Planning**,
**Chat** (ask Claude about the project).

## How the protection works

All data lives in `vault/` and is encrypted (AES-256-GCM) with a key derived from the
username + password. The repo is public, but without the login it only contains unreadable
files. The Claude API key and the GitHub token are stored the same way (`vault/secrets.bin`),
so everybody who can log in can upload and generate summaries.

Commit messages are always just "Update vault", so they never reveal document names.

## One-time setup (in the site: ⚙ Instellingen)

1. **Claude API key**: console.anthropic.com → Billing (add credit) → API keys → Create key.
   This is separate from a claude.ai Pro/Max subscription.
2. **GitHub token**: github.com → Settings → Developer settings → Fine-grained tokens →
   Generate new token. Repository access: *Only select repositories* → `TweedeDijk`.
   Permissions: *Contents: Read and write*.

## Adding documents

Use **+ PDF toevoegen** on the site. For bulk imports from this PC:

1. `git pull` (the website commits too)
2. Put files in `private\` (git-ignored, never uploaded unencrypted). Subfolders become
   folders on the site.
3. `node tools/encrypt.mjs` and enter the login
4. `git add -A`, `git commit -m "Update vault"`, `git push`

## Chat

Claude gets the project background (button in the Chat tab), all summaries, notes and to-do's, and
can search and read every document page by page. It can also search earlier
chats, and it proposes facts worth keeping: those are only stored (in the project background) after
someone clicks **Onthouden**. When asked, it adds, edits, moves or ticks off to-do's and subtasks (saved right away),
including the explanation behind a task's **Info** button; deleting them is only possible in the To-do tab. It can also write a new PDF (report, overview,
letter, checklist): the browser makes the file, and it is only added to Documenten when someone clicks **Opslaan bij Documenten**. The same card
downloads it as an editable Word file. It uses the same Claude API key. Chats, files
uploaded in a chat, and the extracted document text (`vault/text/`) are stored encrypted. The login
is shared, so everybody who can log in sees all chats.

## Constructie

A horizontal timeline of all the work, in order. Work that happens at the same time stands below each other. Each tile has a
status (Toekomst, Bezig, Afgerond), set by hand; the **Nu** marker follows from it. Click a tile for the summary and
the planning (who comes when, to do what). Dates are optional. Stored in `vault/construction.bin`.
Drag a tile with the mouse onto another step to do it at the same time, or between two steps to give it a step of its own; empty steps close up.
On a touch screen, use **Bewerken** to change the place.
Each tile can hold photos, stored encrypted in `vault/construction-files/`; photos over 1.5 MB become a smaller JPEG.
Claude can add and change work and its planning from the Chat tab when asked (saved right away). Deleting and photos are only possible in the tab itself.

## Onkosten

Take a photo of a receipt or pick PDFs/photos. The file is first stored encrypted (`vault/expense-files/`), then
Claude fills in supplier, date, amounts, VAT and category. Every line stays **Te controleren** until someone
compares it with the file and clicks **Klopt**. The site itself checks that the amounts add up and warns about
possible duplicates. The list is `vault/expenses.bin`. Photos over 1.5 MB are stored as a smaller JPEG
(longest side at most 2600 pixels). Quotes (offertes) don't count in the totals.

## Testing locally

`python -m http.server 8000` in this folder, then open http://localhost:8000.
