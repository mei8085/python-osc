"""Tests for per-packet SLIP recovery and the staged-byte size limit."""

import asyncio
import contextlib
import socket
import threading
import time
from collections.abc import Callable
from typing import Any

import pytest

from pythonosc import dispatcher, osc_tcp_server
from pythonosc.osc_message_builder import OscMessageBuilder
from pythonosc.parsing.framing import (
    FramingParser,
    SLIPFraming,
    SLIPStreamDecoder,
    scan_slip_stream,
)
from pythonosc.parsing.slip import (
    END,
    PacketTooLargeError,
    ProtocolError,
    encode as slip_encode,
)


def osc_dgram(address: str, *args: Any) -> bytes:
    builder = OscMessageBuilder(address)
    for arg in args:
        builder.add_arg(arg)
    return builder.build().dgram


P_ONE = osc_dgram("/one", 1)
P_TWO = osc_dgram("/two", 2)
P_THREE = osc_dgram("/three", 3)
P_SMALL = b"/a\x00\x00\x00"

F_ONE = slip_encode(P_ONE)
F_TWO = slip_encode(P_TWO)
F_THREE = slip_encode(P_THREE)
F_SMALL = slip_encode(P_SMALL)

# A SLIP packet with an ESC followed by an illegal byte (0x00).
BAD_ESCAPE = END + b"junk\xdb\x00" + END
# A packet ending with a bare ESC (a truncated escape sequence).
BAD_TRAILING_ESC = END + b"abc\xdb" + END


class TestStrictDefault:
    def test_parser_still_raises_on_bad_packet(self) -> None:
        parser = FramingParser(SLIPFraming())
        with pytest.raises(ProtocolError):
            parser.feed(F_ONE + BAD_ESCAPE + F_TWO)

    def test_framing_decode_stream_still_raises(self) -> None:
        framing = SLIPFraming()
        with pytest.raises(ProtocolError):
            framing.decode_stream(F_ONE + BAD_ESCAPE + F_TWO)

    def test_protocol_error_carries_the_bad_packet(self) -> None:
        parser = FramingParser(SLIPFraming())
        with pytest.raises(ProtocolError) as exc_info:
            parser.feed(BAD_ESCAPE)
        assert exc_info.value.args[0] == b"junk\xdb\x00"


class TestPerPacketRecovery:
    def test_good_packets_around_corruption_are_delivered_in_order(self) -> None:
        parser = FramingParser(SLIPFraming(), recover_errors=True)
        assert parser.feed(F_ONE + BAD_ESCAPE + F_TWO) == [P_ONE, P_TWO]
        assert parser.remaining == b""

    def test_each_bad_packet_is_reported_individually(self) -> None:
        reports: list[ProtocolError] = []
        parser = FramingParser(
            SLIPFraming(), recover_errors=True, on_error=reports.append
        )
        stream = F_ONE + BAD_ESCAPE + F_TWO + BAD_TRAILING_ESC + F_THREE

        assert parser.feed(stream) == [P_ONE, P_TWO, P_THREE]

        assert [error.args[0] for error in parser.errors] == [
            b"junk\xdb\x00",
            b"abc\xdb",
        ]
        assert len(reports) == 2
        assert all(isinstance(error, ProtocolError) for error in reports)
        assert reports == parser.errors
        assert parser.error_count == 2
        assert parser.bad_packets is parser.errors

    def test_callback_receives_one_error_per_bad_packet_in_order(self) -> None:
        seen: list[bytes] = []
        decoder = SLIPStreamDecoder(on_error=lambda error: seen.append(error.args[0]))
        decoder.feed(BAD_ESCAPE + BAD_TRAILING_ESC)
        assert seen == [b"junk\xdb\x00", b"abc\xdb"]

    def test_every_chunk_split_delivers_each_good_packet_once(self) -> None:
        stream = F_ONE + BAD_ESCAPE + F_TWO + BAD_TRAILING_ESC + F_THREE
        expected = [P_ONE, P_TWO, P_THREE]
        for split in range(len(stream) + 1):
            parser = FramingParser(SLIPFraming(), recover_errors=True)
            delivered = parser.feed(stream[:split]) + parser.feed(stream[split:])
            assert delivered == expected, split
            assert len(parser.errors) == 2, split
            assert parser.remaining == b"", split

    def test_bytewise_feeding_recovers(self) -> None:
        stream = F_ONE + BAD_ESCAPE + F_TWO
        parser = FramingParser(SLIPFraming(), recover_errors=True)
        delivered: list[bytes] = []
        for byte in stream:
            delivered.extend(parser.feed(bytes([byte])))
        assert delivered == [P_ONE, P_TWO]
        assert len(parser.errors) == 1
        assert parser.remaining == b""

    def test_delivered_messages_are_not_rediscovered_on_later_feeds(self) -> None:
        parser = FramingParser(SLIPFraming(), recover_errors=True)
        assert parser.feed(F_ONE + BAD_ESCAPE + F_TWO) == [P_ONE, P_TWO]
        assert parser.feed(b"") == []
        assert parser.feed(F_THREE) == [P_THREE]
        assert len(parser.errors) == 1

    def test_drain_errors_returns_and_clears_reports(self) -> None:
        parser = FramingParser(SLIPFraming(), recover_errors=True)
        parser.feed(BAD_ESCAPE)
        drained = parser.drain_errors()
        assert len(drained) == 1
        assert parser.errors == []
        assert parser.drain_errors() == []

    def test_reset_discards_partial_packet_and_recovery_state(self) -> None:
        parser = FramingParser(SLIPFraming(), recover_errors=True)
        parser.feed(F_ONE)
        parser.feed(b"\xc0partial")
        assert parser.remaining == b"partial"
        parser.reset()
        assert parser.remaining == b""
        assert parser.feed(F_TWO) == [P_TWO]

    def test_recovery_enabled_on_framing_directly(self) -> None:
        framing = SLIPFraming(recover_errors=True)
        parser = FramingParser(framing)
        assert parser.feed(F_ONE + BAD_ESCAPE + F_TWO) == [P_ONE, P_TWO]
        assert [error.args[0] for error in framing.errors] == [b"junk\xdb\x00"]
        assert parser.remaining == b""

    def test_decode_stream_recovering_returns_errors(self) -> None:
        framing = SLIPFraming()
        stream = F_ONE + BAD_ESCAPE + F_TWO
        messages, consumed, errors = framing.decode_stream_recovering(stream)
        assert messages == [P_ONE, P_TWO]
        assert consumed == len(stream)
        assert len(errors) == 1
        assert errors[0].args[0] == b"junk\xdb\x00"

    def test_scan_slip_stream_function(self) -> None:
        messages, consumed, errors = scan_slip_stream(F_ONE + BAD_ESCAPE + F_TWO)
        assert messages == [P_ONE, P_TWO]
        assert consumed == len(F_ONE + BAD_ESCAPE + F_TWO)
        assert len(errors) == 1

    def test_common_keyword_aliases_are_accepted(self) -> None:
        reports: list[ProtocolError] = []
        parser = FramingParser(
            SLIPFraming(),
            recovery=True,
            max_pending_packet_size=10,
            error_handler=reports.append,
        )
        assert parser.recover_errors is True
        assert parser.max_packet_size == 10
        assert parser.on_error is not None
        parser.feed(END + b"x" * 20)
        assert len(parser.errors) == 1
        assert isinstance(parser.errors[0], PacketTooLargeError)
        # The aliased error handler received the same report.
        assert len(reports) == 1
        assert reports[0] is parser.errors[0]

    def test_unknown_keyword_raises_type_error(self) -> None:
        with pytest.raises(TypeError, match="unexpected keyword"):
            FramingParser(SLIPFraming(), bogus_option=True)


class TestPacketSizeLimit:
    def test_incomplete_runaway_packet_is_discarded_at_limit(self) -> None:
        parser = FramingParser(SLIPFraming(), recover_errors=True, max_packet_size=10)
        assert parser.feed(END + b"x" * 30) == []
        assert parser.remaining == b""

        assert len(parser.errors) == 1
        error = parser.errors[0]
        assert isinstance(error, PacketTooLargeError)
        assert error.max_size == 10
        assert error.packet == b"x" * 30

        # A complete message arriving afterwards is delivered normally.
        assert parser.feed(F_ONE) == [P_ONE]
        assert parser.remaining == b""

    def test_limit_is_inclusive_at_exactly_the_boundary(self) -> None:
        decoder = SLIPStreamDecoder(max_packet_size=4)
        assert decoder.feed(b"abcd") == []
        assert decoder.pending == b"abcd"
        assert decoder.errors == []

        assert decoder.feed(b"e") == []
        assert len(decoder.errors) == 1
        assert isinstance(decoder.errors[0], PacketTooLargeError)
        assert decoder.pending == b""

    def test_bytewise_runaway_then_small_good_packet(self) -> None:
        parser = FramingParser(SLIPFraming(), recover_errors=True, max_packet_size=8)
        delivered: list[bytes] = []
        for byte in END + b"y" * 20 + END + F_SMALL:
            delivered.extend(parser.feed(bytes([byte])))

        assert delivered == [P_SMALL]
        oversized = [
            error for error in parser.errors if isinstance(error, PacketTooLargeError)
        ]
        assert len(oversized) == 1
        assert parser.remaining == b""

    def test_oversized_packet_discard_resyncs_across_chunks(self) -> None:
        decoder = SLIPStreamDecoder(max_packet_size=16)
        # First chunk: an unterminated runaway that crosses the limit.
        assert decoder.feed(END + b"z" * 100) == []
        assert any(isinstance(error, PacketTooLargeError) for error in decoder.errors)

        # Next chunk contains the runaway's terminating END followed by
        # good packets and another corrupt packet.
        assert decoder.feed(F_ONE + BAD_ESCAPE + F_TWO) == [P_ONE, P_TWO]
        assert decoder.pending == b""

    def test_discard_state_ends_at_next_end(self) -> None:
        decoder = SLIPStreamDecoder(max_packet_size=4)
        decoder.feed(b"abcde")  # crosses the limit without a leading END
        assert isinstance(decoder.errors[0], PacketTooLargeError)

        # The leading END of the next canonical packet doubles as the END
        # that terminates the discarded oversized packet; its payload then
        # decodes normally.
        assert decoder.feed(END + F_ONE) == [P_ONE]
        assert decoder.pending == b""

    def test_reset_clears_discard_state(self) -> None:
        decoder = SLIPStreamDecoder(max_packet_size=4)
        decoder.feed(b"abcde")
        assert decoder.errors
        decoder.reset()
        assert decoder.pending == b""
        assert decoder.feed(F_ONE) == [P_ONE]

    @pytest.mark.parametrize(
        "factory",
        [
            lambda: FramingParser(
                SLIPFraming(), recover_errors=True, max_packet_size=-1
            ),
            lambda: SLIPStreamDecoder(max_packet_size=-1),
            lambda: SLIPFraming(max_packet_size=-1),
            lambda: scan_slip_stream(b"", max_packet_size=-1),
        ],
    )
    def test_negative_limit_rejected(self, factory: Callable[[], Any]) -> None:
        with pytest.raises(ValueError, match="non-negative"):
            factory()

    def test_hard_buffer_limit_still_raises_in_recovery_mode(self) -> None:
        parser = FramingParser(SLIPFraming(), recover_errors=True, max_buffer_size=16)
        with pytest.raises(ValueError, match="Buffer is too large"):
            parser.feed(b"x" * 17)


class TestSLIPStreamDecoderBasics:
    def test_pending_reports_incomplete_segment(self) -> None:
        decoder = SLIPStreamDecoder()
        assert decoder.feed(F_ONE) == [P_ONE]
        assert decoder.feed(P_ONE[:3]) == []
        assert decoder.pending == P_ONE[:3]
        assert decoder.feed(P_ONE[3:] + END) == [P_ONE]

    def test_drain_errors(self) -> None:
        decoder = SLIPStreamDecoder()
        decoder.feed(BAD_ESCAPE)
        assert len(decoder.drain_errors()) == 1
        assert decoder.errors == []


class TestTCPThreadedServerRecovery:
    def test_corrupt_packet_does_not_stop_later_messages(self) -> None:
        received: list[str] = []
        errors: list[ProtocolError] = []
        second_received = threading.Event()

        def handle_one(address: str, *args: object) -> None:
            received.append(address)

        def handle_two(address: str, *args: object) -> None:
            received.append(address)
            second_received.set()

        disp = dispatcher.Dispatcher()
        disp.map("/one", handle_one)
        disp.map("/two", handle_two)

        server = osc_tcp_server.ThreadingOSCTCPServer(
            ("127.0.0.1", 0),
            disp,
            recover_errors=True,
            on_error=errors.append,
        )
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                sock.sendall(F_ONE + BAD_ESCAPE + F_TWO)
                assert second_received.wait(5), "later OSC message never arrived"

            assert received == ["/one", "/two"]
            assert len(errors) == 1
            assert isinstance(errors[0], ProtocolError)
            assert errors[0].args[0] == b"junk\xdb\x00"
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

    def test_default_strict_server_closes_connection_after_bad_packet(self) -> None:
        received: list[str] = []
        first_received = threading.Event()

        def handle_one(address: str, *args: object) -> None:
            received.append(address)
            first_received.set()

        disp = dispatcher.Dispatcher()
        disp.map("/one", handle_one)
        server = osc_tcp_server.ThreadingOSCTCPServer(("127.0.0.1", 0), disp)
        # Silence the socketserver traceback printed for the expected error.
        server.handle_error = lambda *args, **kwargs: None  # type: ignore[method-assign]

        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                sock.settimeout(5)
                sock.sendall(F_ONE)
                assert first_received.wait(5)

                sock.sendall(BAD_ESCAPE + F_TWO)

                # The strict decoder raises and the handler connection is closed.
                closed = False
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    try:
                        chunk = sock.recv(1024)
                    except (ConnectionResetError, OSError):
                        closed = True
                        break
                    if chunk == b"":
                        closed = True
                        break
                assert closed, "connection was not closed after the corrupt packet"

            assert received == ["/one"]
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)


class TestAsyncTCPServerRecovery:
    def test_async_server_recovers_from_corrupt_packet(self) -> None:
        async def scenario() -> None:
            received: list[str] = []
            errors: list[ProtocolError] = []
            second_received = asyncio.Event()

            disp = dispatcher.Dispatcher()

            def handle_one(address: str, *args: object) -> None:
                received.append(address)

            def handle_two(address: str, *args: object) -> None:
                received.append(address)
                second_received.set()

            disp.map("/one", handle_one)
            disp.map("/two", handle_two)

            server = osc_tcp_server.AsyncOSCTCPServer(
                "127.0.0.1",
                0,
                disp,
                recover_errors=True,
                on_error=errors.append,
            )
            serve_task = asyncio.create_task(server.start())
            try:
                for _ in range(100):
                    listening = getattr(server, "_server", None)
                    if listening is not None and listening.sockets:
                        break
                    await asyncio.sleep(0.01)
                else:  # pragma: no cover - defensive
                    raise RuntimeError("async server did not start")

                port = server._server.sockets[0].getsockname()[1]
                reader, writer = await asyncio.open_connection("127.0.0.1", port)
                try:
                    writer.write(F_ONE + BAD_ESCAPE + F_TWO)
                    await writer.drain()
                    await asyncio.wait_for(second_received.wait(), timeout=5)

                    assert received == ["/one", "/two"]
                    assert len(errors) == 1
                    assert isinstance(errors[0], ProtocolError)
                finally:
                    writer.close()
                    with contextlib.suppress(Exception):
                        await writer.wait_closed()
            finally:
                await server.stop()
                serve_task.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await serve_task

        asyncio.run(scenario())


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
