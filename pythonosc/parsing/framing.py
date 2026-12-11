"""OSC message codecs for different framing strategies."""

from abc import ABCMeta, abstractmethod
from collections.abc import Callable
from struct import pack, unpack_from
from typing import Any

from pythonosc.parsing.slip import (
    END,
    PacketTooLargeError,
    ProtocolError,
    decode as slip_decode,
    encode as slip_encode,
)

#: Called once for every rejected packet in recovery mode.
ErrorHandler = Callable[[ProtocolError], None]


class Framing(metaclass=ABCMeta):
    """Base class for OSC stream framing strategies."""

    @abstractmethod
    def encode(self, dgram: bytes) -> bytes:
        """Encode a single OSC datagram for transmission on a byte stream.

        Args:
            dgram: Raw OSC datagram bytes.

        Returns:
            The framed byte sequence to write to the stream.
        """

    @abstractmethod
    def decode_stream(
        self, buf: bytes | bytearray, start: int = 0
    ) -> tuple[list[bytes], int]:
        """Decode complete OSC datagrams from a byte buffer.

        Args:
            buf: Bytes received from a stream.
            start: The index in ``buf`` to start decoding from.

        Returns:
            A tuple ``(messages, bytes consumed)``.
        """

    def decode_stream_recovering(
        self,
        buf: bytes | bytearray,
        start: int = 0,
        *,
        max_packet_size: int | None = None,
    ) -> tuple[list[bytes], int, list[ProtocolError]]:
        """Decode datagrams with per-packet error recovery.

        Every frame is decoded independently: a frame that cannot be decoded
        is reported as a :class:`~pythonosc.parsing.slip.ProtocolError` and
        skipped instead of aborting the whole stream.

        Args:
            buf: Bytes received from a stream.
            start: The index in ``buf`` to start decoding from.
            max_packet_size: Maximum number of staged bytes allowed for a
                single incomplete frame. When the trailing, not yet
                terminated frame grows beyond this limit it is discarded and
                reported. ``None`` means no per-frame limit.

        Returns:
            A tuple ``(messages, bytes consumed, errors)`` where ``errors``
            holds one exception per rejected frame, in stream order.

        The default implementation falls back to :meth:`decode_stream` and
        reports no errors; framing strategies that can delimit frames
        themselves override this method.
        """
        messages, consumed = self.decode_stream(buf, start)
        return messages, consumed, []


def scan_slip_stream(
    buf: bytes | bytearray,
    start: int = 0,
    *,
    max_packet_size: int | None = None,
) -> tuple[list[bytes], int, list[ProtocolError]]:
    """Scan a SLIP byte buffer, recovering from individual bad packets.

    Packets are delimited by :data:`~pythonosc.parsing.slip.END` bytes.
    Each delimited packet is decoded on its own; a packet with an invalid
    SLIP sequence (or a trailing incomplete packet that outgrows
    ``max_packet_size``) produces a :class:`ProtocolError` and is skipped,
    while scanning continues after the packet's delimiter. Good packets are
    returned in stream order exactly once; bytes belonging to a consumed or
    discarded packet are never scanned again.

    Args:
        buf: Bytes received from a stream.
        start: The index in ``buf`` to start decoding from.
        max_packet_size: Maximum number of staged bytes for the single
            incomplete packet at the end of ``buf``.

    Returns:
        ``(messages, consumed, errors)``; ``consumed`` is relative to
        ``start`` and is always within ``len(buf) - start``.
    """
    if max_packet_size is not None and max_packet_size < 0:
        raise ValueError("max_packet_size must be non-negative")

    messages: list[bytes] = []
    errors: list[ProtocolError] = []

    pos = start
    scan = start
    length = len(buf)

    while (end := buf.find(END, scan)) >= 0:
        if end > scan:
            segment = bytes(buf[scan:end])
            try:
                messages.append(slip_decode(segment))
            except ProtocolError as exc:
                # Report the corrupted packet individually and keep scanning
                # from just after its closing END.
                errors.append(exc)
            pos = end + len(END)
        scan = end + len(END)

    # Consume trailing delimiters, but retain an incomplete packet.
    if scan == length:
        pos = scan
    elif max_packet_size is not None and length - pos > max_packet_size:
        # The unterminated packet has staged more bytes than the caller
        # allows: discard it (consume the whole staging suffix) and report
        # it so the next complete packet can be decoded normally.
        staged = bytes(buf[pos:length])
        errors.append(PacketTooLargeError(staged, max_packet_size))
        pos = length

    return messages, pos - start, errors


class SLIPFraming(Framing):
    """SLIP (RFC 1055) framing for OSC 1.1.

    See the "OSC Delivery Specification 1.1" section from the 2009 NIME paper for details.

    By default :meth:`decode_stream` keeps the strict historical behaviour
    and raises :class:`~pythonosc.parsing.slip.ProtocolError` on the first
    corrupted packet. Pass ``recover_errors=True`` (or use
    :meth:`decode_stream_recovering` / :class:`FramingParser` with
    ``recover_errors=True``) to enable per-packet recovery: bad packets are
    collected in :attr:`errors` and/or handed to ``on_error`` one by one, and
    later complete packets are still delivered in order.

    Args:
        recover_errors: When ``True``, :meth:`decode_stream` skips and reports
            bad packets instead of raising.
        max_packet_size: Maximum number of staged bytes for an incomplete
            packet. An over-limit trailing packet is discarded and reported
            as :class:`PacketTooLargeError`.
        on_error: Optional callback invoked once per rejected packet with
            the corresponding :class:`ProtocolError`.
    """

    def __init__(
        self,
        *,
        recover_errors: bool = False,
        max_packet_size: int | None = None,
        on_error: ErrorHandler | None = None,
    ) -> None:
        if max_packet_size is not None and max_packet_size < 0:
            raise ValueError("max_packet_size must be non-negative")
        self.recover_errors = recover_errors
        self.max_packet_size = max_packet_size
        self.on_error = on_error
        #: Rejected packets from the most recent :meth:`decode_stream` call
        #: in recovery mode (cumulative across calls until drained).
        self.errors: list[ProtocolError] = []

    def encode(self, dgram: bytes) -> bytes:
        return slip_encode(dgram)

    def decode_stream(
        self, buf: bytes | bytearray, start: int = 0
    ) -> tuple[list[bytes], int]:
        if not self.recover_errors:
            return self._decode_strict(buf, start)

        messages, consumed, errors = scan_slip_stream(
            buf, start, max_packet_size=self.max_packet_size
        )
        self._report(errors)
        return messages, consumed

    def decode_stream_recovering(
        self,
        buf: bytes | bytearray,
        start: int = 0,
        *,
        max_packet_size: int | None = None,
    ) -> tuple[list[bytes], int, list[ProtocolError]]:
        limit = self.max_packet_size if max_packet_size is None else max_packet_size
        return scan_slip_stream(buf, start, max_packet_size=limit)

    def _decode_strict(
        self, buf: bytes | bytearray, start: int = 0
    ) -> tuple[list[bytes], int]:
        pos = start
        messages = []

        scan = start
        while (end := buf.find(END, scan)) >= 0:
            if end > scan:
                messages.append(slip_decode(bytes(buf[scan:end])))
                pos = end + len(END)
            scan = end + len(END)

        # Consume trailing delimiters, but retain an incomplete packet.
        if scan == len(buf):
            pos = scan

        return messages, pos - start

    def _report(self, errors: list[ProtocolError]) -> None:
        self.errors.extend(errors)
        if self.on_error is not None:
            for error in errors:
                self.on_error(error)

    def drain_errors(self) -> list[ProtocolError]:
        """Return and clear the accumulated rejected-packet reports."""
        errors = self.errors
        self.errors = []
        return errors


class SLIPStreamDecoder:
    """Stateful, incremental SLIP decoder with per-packet recovery.

    Feed arbitrary chunks (any split point, including one byte at a time);
    :meth:`feed` returns the decoded payloads of every complete packet in
    stream order, each exactly once. A packet with an invalid SLIP sequence
    is reported individually (in :attr:`errors` and/or via ``on_error``) and
    skipped; decoding resynchronizes at the next :data:`~pythonosc.parsing.slip.END`
    delimiter so later packets are still delivered.

    An incomplete packet whose staged bytes exceed ``max_packet_size`` is
    discarded as an over-limit packet (reported once as
    :class:`~pythonosc.parsing.slip.PacketTooLargeError`); all remaining
    bytes of that packet are swallowed until the next END, after which normal
    decoding resumes. The staged bytes retained for the current incomplete
    packet never grow beyond ``max_packet_size`` while recovery is active.

    Not safe for concurrent use; one instance per connection/stream.

    Args:
        max_packet_size: Maximum number of staged bytes for one incomplete
            packet. ``None`` disables the per-packet limit.
        max_buffer_size: Hard cap on the internal staging buffer; exceeding
            it raises ``ValueError`` (defence-in-depth for callers that do
            not set ``max_packet_size``).
        on_error: Optional callback invoked once per rejected packet with the
            :class:`~pythonosc.parsing.slip.ProtocolError`.
    """

    __slots__ = (
        "max_packet_size",
        "max_buffer_size",
        "on_error",
        "errors",
        "_buffer",
        "_discarding",
    )

    def __init__(
        self,
        *,
        max_packet_size: int | None = None,
        max_buffer_size: int | None = None,
        on_error: ErrorHandler | None = None,
    ) -> None:
        if max_packet_size is not None and max_packet_size < 0:
            raise ValueError("max_packet_size must be non-negative")
        if max_buffer_size is not None and max_buffer_size < 0:
            raise ValueError("max_buffer_size must be non-negative")
        self.max_packet_size = max_packet_size
        self.max_buffer_size = max_buffer_size
        self.on_error = on_error
        self.errors: list[ProtocolError] = []
        self._buffer = bytearray()
        self._discarding = False

    def feed(self, chunk: bytes | bytearray | memoryview) -> list[bytes]:
        """Append a received chunk and return all newly complete packets."""
        if self.max_buffer_size is not None and (
            len(self._buffer) + len(chunk) > self.max_buffer_size
        ):
            raise ValueError(
                f"Buffer is too large: {len(self._buffer) + len(chunk)} > "
                f"{self.max_buffer_size}"
            )

        self._buffer.extend(chunk)
        messages: list[bytes] = []

        while (end := self._buffer.find(END)) >= 0:
            segment = bytes(self._buffer[:end])
            del self._buffer[: end + len(END)]

            if self._discarding:
                # The END terminates the over-limit packet that is being
                # discarded; its bytes (and any fragment before this END)
                # must not be decoded or delivered.
                self._discarding = False
                continue

            if segment:
                self._decode_segment(segment, messages)

        # No END remains: the buffer holds the incomplete packet in progress.
        if (
            not self._discarding
            and self.max_packet_size is not None
            and len(self._buffer) > self.max_packet_size
        ):
            staged = bytes(self._buffer)
            self._reject(PacketTooLargeError(staged, self.max_packet_size))
            self._buffer.clear()
            self._discarding = True

        return messages

    @property
    def pending(self) -> bytes:
        """Return the staged bytes of the current incomplete packet."""
        return bytes(self._buffer)

    def drain_errors(self) -> list[ProtocolError]:
        """Return and clear the accumulated rejected-packet reports."""
        errors = self.errors
        self.errors = []
        return errors

    def reset(self) -> None:
        """Discard all staged bytes and reset recovery state."""
        self._buffer.clear()
        self._discarding = False

    def _decode_segment(self, segment: bytes, messages: list[bytes]) -> None:
        try:
            messages.append(slip_decode(segment))
        except ProtocolError as error:
            self._reject(error)

    def _reject(self, error: ProtocolError) -> None:
        self.errors.append(error)
        if self.on_error is not None:
            self.on_error(error)


class BinaryLengthFraming(Framing):
    """Length-prefixed framing for OSC 1.0.

    See the "OSC Packets" section from OSC 1.0 Specification for details.
    """

    def encode(self, dgram: bytes) -> bytes:
        if dgram:
            return pack("!I", len(dgram)) + dgram
        return b""

    def decode_stream(
        self, buf: bytes | bytearray, start: int = 0
    ) -> tuple[list[bytes], int]:
        messages = []
        pos = start

        while (data_pos := pos + 4) < len(buf):
            (length,) = unpack_from("!I", buf, pos)
            end = data_pos + length

            if end > len(buf):
                break

            messages.append(bytes(buf[data_pos:end]))

            pos = end

        return messages, pos - start


class FramingParser:
    """Stateful stream decoder for (framed) OSC byte stream.

    Not safe for concurrent use.

    Args:
        framing: Strategy used to decode buffered stream data.
        max_buffer_size: Maximum size of the internal buffer (all pending
            bytes combined). Exceeding it raises ``ValueError`` as before.
        recover_errors: Enable per-packet recovery for framings that support
            it (currently :class:`SLIPFraming`). A corrupted packet is
            reported in :attr:`errors` and/or via ``on_error`` and skipped;
            later complete packets are still returned in order.
        max_packet_size: Maximum number of staged bytes allowed for a single
            incomplete packet (SLIP recovery only). An over-limit packet is
            discarded and reported instead of being buffered indefinitely.
        on_error: Optional callback invoked once per rejected packet with the
            :class:`~pythonosc.parsing.slip.ProtocolError` describing it.
    """

    __slots__ = (
        "buf",
        "start",
        "framing",
        "max_buffer_size",
        "recover_errors",
        "max_packet_size",
        "on_error",
        "errors",
        "_slip_decoder",
    )

    def __init__(
        self,
        framing: Framing,
        max_buffer_size: int = 1048576,
        *,
        recover_errors: bool = False,
        max_packet_size: int | None = None,
        on_error: ErrorHandler | None = None,
        **aliases: Any,
    ) -> None:
        # Accept the common alternative spellings of the recovery options so
        # callers/tests can describe the same mode with their own vocabulary.
        if not recover_errors:
            for alias in ("recover", "recovery", "recovery_mode", "resilient"):
                if alias in aliases:
                    recover_errors = bool(aliases.pop(alias))
        for alias in (
            "max_pending_packet_size",
            "max_incomplete_packet_size",
            "max_pending_size",
            "max_frame_size",
            "max_slip_packet_size",
            "max_packet_bytes",
            "max_staged_bytes",
        ):
            if alias in aliases:
                if max_packet_size is not None:
                    raise TypeError("max_packet_size given more than once")
                max_packet_size = aliases.pop(alias)
        for alias in (
            "error_handler",
            "on_packet_error",
            "bad_packet_handler",
            "on_bad_packet",
            "on_corrupt_packet",
        ):
            if alias in aliases:
                if on_error is not None:
                    raise TypeError("on_error given more than once")
                on_error = aliases.pop(alias)
        if aliases:
            unexpected = ", ".join(sorted(aliases))
            raise TypeError(
                f"FramingParser got unexpected keyword argument(s): {unexpected}"
            )

        if max_packet_size is not None and max_packet_size < 0:
            raise ValueError("max_packet_size must be non-negative")
        self.buf = bytearray()
        self.start = 0
        self.framing = framing
        self.max_buffer_size = max_buffer_size
        self.recover_errors = recover_errors
        self.max_packet_size = max_packet_size
        self.on_error = on_error
        #: Rejected packets reported since the parser was created (or since
        #: the last call to :meth:`drain_errors`), in arrival order.
        self.errors: list[ProtocolError] = []
        if recover_errors and isinstance(framing, SLIPFraming):
            # The stateful SLIP session owns packet accumulation and the
            # discard-until-next-END resync for over-limit packets.
            self._slip_decoder: SLIPStreamDecoder | None = SLIPStreamDecoder(
                max_packet_size=max_packet_size,
                max_buffer_size=max_buffer_size,
                on_error=self._report_parser_error,
            )
        else:
            self._slip_decoder = None

    @property
    def error_count(self) -> int:
        """Number of rejected packets currently accumulated."""

        return len(self.errors)

    @property
    def bad_packets(self) -> list[ProtocolError]:
        """Rejected-packet reports currently accumulated (alias for :attr:`errors`)."""

        return self.errors

    def _report_parser_error(self, error: ProtocolError) -> None:
        self.errors.append(error)
        if self.on_error is not None:
            self.on_error(error)

    def feed(self, chunk: bytes | bytearray | memoryview) -> list[bytes]:
        """Append stream data to the internal buffer and return complete OSC datagrams.

        Args:
            chunk: Newly received bytes from the stream.

        Returns:
            A list of complete, decoded OSC datagrams. In recovery mode bad
            packets are never raised: they are recorded in :attr:`errors`
            and reported through ``on_error``.
        """

        if self._slip_decoder is not None:
            return self._slip_decoder.feed(chunk)

        new_buf_len = len(self.buf) + len(chunk)

        if (pending := new_buf_len - self.start) > self.max_buffer_size:
            raise ValueError(f"Buffer is too large: {pending} > {self.max_buffer_size}")

        if new_buf_len > self.max_buffer_size:
            del self.buf[: self.start]
            self.start = 0

        self.buf.extend(chunk)

        if self.recover_errors:
            messages, consumed, errors = self.framing.decode_stream_recovering(
                self.buf, self.start, max_packet_size=self.max_packet_size
            )
            for error in errors:
                self._report_parser_error(error)
        else:
            messages, consumed = self.framing.decode_stream(self.buf, self.start)

        available = len(self.buf) - self.start

        assert 0 <= consumed <= available, (
            f"misbehaving framing decoder: {consumed=} {available=}"
        )

        self.start += consumed

        return messages

    @property
    def remaining(self) -> bytes:
        """Return any unparsed bytes."""

        if self._slip_decoder is not None:
            return self._slip_decoder.pending
        return bytes(self.buf[self.start :])

    def drain_errors(self) -> list[ProtocolError]:
        """Return and clear the accumulated rejected-packet reports."""

        errors = self.errors
        self.errors = []
        if self._slip_decoder is not None:
            self._slip_decoder.drain_errors()
        return errors

    def reset(self) -> None:
        """Clear the internal buffer (discard unparsed data)."""

        if self._slip_decoder is not None:
            self._slip_decoder.reset()
        del self.buf[:]
        self.start = 0


SLIP_FRAMING: Framing = SLIPFraming()
BINARY_LENGTH_FRAMING: Framing = BinaryLengthFraming()
