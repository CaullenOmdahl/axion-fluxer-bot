"""Attachment preparation: real images, text files, limits and failures."""

import base64
import unittest

from bot.attachments import (
    attachment_prompt_block,
    detect_image_mime,
    file_blocks,
    image_blocks,
    prepare_attachments,
)


class FakeFluxer:
    def __init__(self, files):
        self.files = files

    async def download_attachment(self, attachment, *, max_bytes=16 * 1024 * 1024):
        return self.files.get(str(attachment.get("filename") or ""))


class FakeDeepSeek:
    def __init__(self):
        self.uploads = []

    async def upload_file(self, filename, data, content_type="", *, purpose=""):
        self.uploads.append((filename, purpose, content_type))
        return f"file-api-{len(self.uploads)}"


class TestAttachments(unittest.IsolatedAsyncioTestCase):
    async def test_png_is_detected_from_bytes_and_sent_to_vision(self):
        png = b"\x89PNG\r\n\x1a\n" + b"fake image data"
        fx = FakeFluxer({"shot.png": (png, "application/octet-stream")})
        prepared = await prepare_attachments(
            fx, [{"filename": "shot.png", "content_type": "application/octet-stream", "size": len(png)}]
        )
        self.assertEqual(len(prepared), 1)
        self.assertEqual(prepared[0].kind, "image")
        self.assertEqual(prepared[0].content_type, "image/png")
        self.assertEqual(detect_image_mime(png), "image/png")
        blocks = image_blocks(prepared)
        self.assertEqual(len(blocks), 1)
        self.assertEqual(
            blocks[0]["image_url"]["url"],
            "data:image/png;base64," + base64.b64encode(png).decode("ascii"),
        )
        self.assertIn("shot.png", attachment_prompt_block(prepared))

    async def test_text_attachment_is_included_and_marked_untrusted(self):
        body = b"first line\nsecond line\n"
        fx = FakeFluxer({"notes.txt": (body, "text/plain; charset=utf-8")})
        prepared = await prepare_attachments(fx, [{"filename": "notes.txt", "content_type": "text/plain"}])
        self.assertEqual(prepared[0].kind, "text")
        text = attachment_prompt_block(prepared)
        self.assertIn("first line", text)
        self.assertIn("UNTRUSTED", text)
        self.assertIn("<attachment filename=\"notes.txt\">", text)

    async def test_long_text_is_truncated(self):
        fx = FakeFluxer({"big.log": (b"x" * 5000, "text/plain")})
        prepared = await prepare_attachments(
            fx, [{"filename": "big.log", "content_type": "text/plain"}], max_text_chars=100
        )
        self.assertEqual(prepared[0].kind, "text")
        self.assertIn("truncated", prepared[0].text)
        self.assertLess(len(prepared[0].text), 300)

    async def test_binary_and_failed_downloads_get_clear_notes(self):
        fx = FakeFluxer({"data.bin": (b"\x00\x01\x02\x03", "application/octet-stream")})
        prepared = await prepare_attachments(
            fx,
            [
                {"filename": "data.bin", "content_type": "application/octet-stream"},
                {"filename": "missing.png", "content_type": "image/png"},
            ],
        )
        self.assertEqual(prepared[0].kind, "other")
        self.assertIn("not an image, text or parseable document", prepared[0].note)
        self.assertEqual(prepared[1].kind, "error")
        text = attachment_prompt_block(prepared)
        self.assertIn("could not be read", text)
        self.assertEqual(image_blocks(prepared), [])

    async def test_pdf_document_is_uploaded_for_parsing(self):
        pdf = b"%PDF-1.7\n...fake pdf..."
        fx = FakeFluxer({"report.pdf": (pdf, "application/pdf")})
        ai = FakeDeepSeek()
        prepared = await prepare_attachments(
            fx, [{"filename": "report.pdf", "content_type": "application/pdf"}],
            deepseek=ai, rich_layout=True,
        )
        self.assertEqual(prepared[0].kind, "file")
        self.assertEqual(prepared[0].purpose, "rich_layout_recognition")
        self.assertEqual(file_blocks(prepared), [{"type": "file", "file_id": "file-api-1"}])
        self.assertEqual(ai.uploads[0][1], "rich_layout_recognition")
        self.assertIn("parsed document", attachment_prompt_block(prepared))

    async def test_spreadsheet_uses_user_data_purpose(self):
        fx = FakeFluxer({"sheet.xlsx": (b"PK\x03\x04fake", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")})
        ai = FakeDeepSeek()
        prepared = await prepare_attachments(
            fx, [{"filename": "sheet.xlsx", "content_type": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"}],
            deepseek=ai, rich_layout=True,
        )
        self.assertEqual(prepared[0].purpose, "user_data")
        self.assertEqual(file_blocks(prepared), [{"type": "file", "file_id": "file-api-1"}])

    async def test_document_upload_failure_is_reported_not_fatal(self):
        class BadDeepSeek:
            async def upload_file(self, *a, **kw):
                raise RuntimeError("HTTP 400 unsupported")
        fx = FakeFluxer({"bad.pdf": (b"%PDF-1.7", "application/pdf")})
        prepared = await prepare_attachments(
            fx, [{"filename": "bad.pdf", "content_type": "application/pdf"}], deepseek=BadDeepSeek()
        )
        self.assertEqual(prepared[0].kind, "error")
        self.assertIn("could not be uploaded", prepared[0].note)
        self.assertEqual(file_blocks(prepared), [])

    async def test_image_count_is_capped(self):
        png = b"\x89PNG\r\n\x1a\n" + b"x"
        files = {f"i{i}.png": (png, "image/png") for i in range(3)}
        fx = FakeFluxer(files)
        prepared = await prepare_attachments(
            fx,
            [{"filename": f"i{i}.png", "content_type": "image/png"} for i in range(3)],
            max_images=2,
        )
        self.assertEqual(sum(p.kind == "image" for p in prepared), 2)
        self.assertIn("too many images", prepared[2].note)


if __name__ == "__main__":
    unittest.main()
