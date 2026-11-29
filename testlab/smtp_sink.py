"""Minimal local SMTP sink for testing Cataphract e-mail alerts (127.0.0.1:8025, no TLS - development only).

Accepts any message and appends it to testlab/smtp_sink.jsonl as {"from", "to", "data"}.
Run: python testlab/smtp_sink.py
"""
import asyncio
import json
from pathlib import Path

OUT = Path(__file__).with_name("smtp_sink.jsonl")


async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    def say(line: str):
        writer.write((line + "\r\n").encode())
    say("220 sink.local ESMTP lab")
    mail_from, rcpt, data_mode, data = "", [], False, []
    while True:
        raw = await reader.readline()
        if not raw:
            break
        line = raw.decode("utf-8", "replace").rstrip("\r\n")
        if data_mode:
            if line == ".":
                data_mode = False
                with OUT.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps({"from": mail_from, "to": rcpt, "data": "\n".join(data)}) + "\n")
                say("250 OK queued")
                mail_from, rcpt, data = "", [], []
            else:
                data.append(line[1:] if line.startswith("..") else line)
            continue
        cmd = line.split(" ", 1)[0].upper()
        if cmd in ("EHLO", "HELO"):
            say("250-sink.local")
            say("250 8BITMIME")
        elif cmd == "MAIL":
            mail_from = line.split(":", 1)[1].strip(" <>")
            say("250 OK")
        elif cmd == "RCPT":
            rcpt.append(line.split(":", 1)[1].strip(" <>"))
            say("250 OK")
        elif cmd == "DATA":
            data_mode = True
            say("354 End data with <CR><LF>.<CR><LF>")
        elif cmd == "QUIT":
            say("221 Bye")
            await writer.drain()
            break
        else:
            say("250 OK")
        await writer.drain()
    writer.close()


async def main():
    server = await asyncio.start_server(handle, "127.0.0.1", 8025)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
