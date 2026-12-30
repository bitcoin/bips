(** The restricted form of the Lean specification ([Restricted.lean]), as rocq-lean-import
    translates its export. *)
From LeanImport Require Export Lean.
(** [spec.out] is the output of lean4export for the restricted form; the Makefile writes it
    to this directory. What the importer prints goes to [import.out]. *)
Redirect "import" Lean Import "spec.out".
