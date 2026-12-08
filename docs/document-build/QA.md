# Document QA

Final DOCX: docs/deliverables/Hybrid_IoT_Attack_Scenarios_and_Response_Playbooks_VI.docx
SHA256: 62c220e83e3c0f44732f1131859df03bfa654e81feb09464a2f649b93565725b
Pages: 22. All initial pages visually reviewed; revised pages reviewed again.
Pixel comparison confirmed remaining final pages identical to reviewed versions.
No clipping, overflow or missing Vietnamese glyphs observed. Title border removed.
Known local credential scan passed. SC01-SC08 and references S1-S10 present.
No attack scenario executed while authoring this document.

Rendering: packaged render_docx.py in isolated Docker image hybrid-iot-doc-render:local,
network disabled during rendering, Windows fonts mounted read-only.
Managed document runtime/dependency loader not exposed in this session; isolated
F:/iot/document-tools used for authoring. Initial native render failed because
soffice.exe absent. Word COM export stalled; only the task-created Word process
was stopped. Dockerfile.render provides the reproducible rendering fallback.
Intermediate PNG/PDF files are internal QA, not requested deliverables.
