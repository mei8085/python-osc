Server
=========

The server receives OSC Messages from connected clients and invoked the appropriate callback functions with the dispatcher. There are several server types available.
Server implementations are available for both UDP and TCP protocols.

Blocking Server
-----------------

The blocking server type is the simplest of them all. Once it starts to serve, it blocks the program execution forever and remains idle inbetween handling requests. This type is good enough if your application is very simple and only has to react to OSC messages coming in and nothing else.

.. code-block:: python

    from pythonosc.dispatcher import Dispatcher
    from pythonosc.osc_server import BlockingOSCUDPServer


    def print_handler(address, *args):
        print(f"{address}: {args}")


    def default_handler(address, *args):
        print(f"DEFAULT {address}: {args}")


    dispatcher = Dispatcher()
    dispatcher.map("/something/*", print_handler)
    dispatcher.set_default_handler(default_handler)

    ip = "127.0.0.1"
    port = 1337

    server = BlockingOSCUDPServer((ip, port), dispatcher)
    server.serve_forever()  # Blocks forever


Threading Server
------------------

Each incoming packet will be handled in it's own thread. This also blocks further program execution, but allows concurrent handling of multiple incoming messages. Otherwise usage is identical to blocking type. Use for lightweight message handlers.


Forking Server
-----------------

The process is forked every time a packet is coming in. Also blocks program execution forever. Use for heavyweight message handlers.


Async Server
-------------

This server type takes advantage of the asyncio functionality of python, and allows truly non-blocking parallel execution of both your main loop and the server loop. You can use it in two ways, exclusively and concurrently. In the concurrent mode other tasks (like a main loop) can run in parallel to the server, meaning that the server doesn't block further program execution. In exclusive mode the server task is the only task that is started.

Concurrent Mode
^^^^^^^^^^^^^^^^^

Use this mode if you have a main program loop that needs to run without being blocked by the server. The below example runs ``init_main()`` once, which creates the serve endpoint and adds it to the asyncio event loop. The transport object is returned, which is required later to clean up the endpoint and release the socket. Afterwards we start the main loop with ``await loop()``. The example loop runs 10 times and sleeps for a second on every iteration. During the sleep the program execution is handed back to the event loop which gives the serve endpoint a chance to handle incoming OSC messages. Your loop needs to at least do an ``await asyncio.sleep(0)`` every iteration, otherwise your main loop will never release program control back to the event loop.

.. code-block:: python

    from pythonosc.osc_server import AsyncIOOSCUDPServer
    from pythonosc.dispatcher import Dispatcher
    import asyncio


    def filter_handler(address, *args):
        print(f"{address}: {args}")


    dispatcher = Dispatcher()
    dispatcher.map("/filter", filter_handler)

    ip = "127.0.0.1"
    port = 1337


    async def loop():
        """Example main loop that only runs for 10 iterations before finishing"""
        for i in range(10):
            print(f"Loop {i}")
            await asyncio.sleep(1)


    async def init_main():
        server = AsyncIOOSCUDPServer((ip, port), dispatcher, asyncio.get_event_loop())
        transport, protocol = await server.create_serve_endpoint()  # Create datagram endpoint and start serving

        await loop()  # Enter main loop of program

        transport.close()  # Clean up serve endpoint


    asyncio.run(init_main())


Exclusive Mode
^^^^^^^^^^^^^^^^^

This mode comes without a main loop. You only have the OSC server running in the event loop initially. You could of course use an OSC message to start a main loop from within a handler.

.. code-block:: python

    from pythonosc.osc_server import AsyncIOOSCUDPServer
    from pythonosc.dispatcher import Dispatcher
    import asyncio


    def filter_handler(address, *args):
        print(f"{address}: {args}")


    dispatcher = Dispatcher()
    dispatcher.map("/filter", filter_handler)

    ip = "127.0.0.1"
    port = 1337

    server = AsyncIOOSCUDPServer((ip, port), dispatcher, asyncio.get_event_loop())
    server.serve()


TCP SLIP stream recovery
--------------------------

OSC 1.1 TCP streams use SLIP framing. By default a corrupted SLIP packet
(an invalid escape sequence) makes the decoder raise
:class:`pythonosc.parsing.slip.ProtocolError`; in the TCP handlers this ends
the connection handling for that client, so later complete messages on the
same connection are not processed.

Pass ``recover_errors=True`` to any TCP server (or client) to enable
per-packet recovery. Each bad packet is reported individually through the
``on_error`` callback (or a warning log when no callback is given) and
skipped; the following complete OSC messages on the same connection continue
to be delivered in order, exactly once.

``max_packet_size`` optionally bounds the staged bytes of a single
incomplete packet. An unterminated packet that grows beyond the limit is
discarded and reported as
:class:`pythonosc.parsing.slip.PacketTooLargeError`; decoding resynchronizes
at the next SLIP ``END`` delimiter and new complete messages are still
received. Setting ``max_packet_size`` also enables recovery.

.. code-block:: python

    from pythonosc.dispatcher import Dispatcher
    from pythonosc.osc_tcp_server import ThreadingOSCTCPServer
    from pythonosc.parsing.slip import ProtocolError

    def report_bad_packet(error: ProtocolError) -> None:
        print("Dropped corrupted SLIP packet:", error.args[0])

    dispatcher = Dispatcher()
    dispatcher.map("/note", lambda address, value: print(address, value))

    server = ThreadingOSCTCPServer(
        ("127.0.0.1", 5005),
        dispatcher,
        mode="1.1",
        recover_errors=True,
        max_packet_size=65536,
        on_error=report_bad_packet,
    )
    server.serve_forever()

The same recovery mode is available directly on the stream decoder:

.. code-block:: python

    from pythonosc.parsing.framing import FramingParser, SLIPFraming

    parser = FramingParser(
        SLIPFraming(),
        recover_errors=True,
        max_packet_size=65536,
        on_error=lambda error: print("bad packet:", error),
    )
    messages = parser.feed(chunk)   # complete OSC datagrams only
    print(parser.errors)            # one ProtocolError per rejected packet


Server Module Documentation
------------------------------

.. automodule:: pythonosc.osc_server
  :special-members:
  :members:
  :exclude-members: __weakref__

.. automodule:: pythonosc.osc_tcp_server
  :special-members:
  :members:
  :exclude-members: __weakref__
