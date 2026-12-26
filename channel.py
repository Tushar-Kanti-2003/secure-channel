#!/usr/bin/env python3
"""The one command-line tool for the secure channel.

  demo      handshake and encrypted exchange, start to finish, in one terminal
  attack    Eve tries to break in; shows which check stops each attempt

  keygen    make a long-term key pair
  listen    wait for a peer over TCP, then chat
  connect   connect to a peer over TCP, then chat
  mitm      sit between the two and interfere (needs a third terminal)

Exit codes: 0 success, 1 rejected as not authentic or cut short, 2 usage, file or network error.
"""
import argparse
import os
import re
import signal
import socket
import sys
import threading

from securechannel import attacks, identity, wire
from securechannel.handshake import HandshakeError, Initiator, Responder
from securechannel.session import RecordRejected

PORT, MITM_PORT = 7159, 7160


def say(text=""):
    print(text, flush=True)


def short(hex_digest):
    """The first 128 bits of a fingerprint, in groups that are easy to read aloud."""
    return " ".join(hex_digest[i:i + 4] for i in range(0, 32, 4))


def printable(message):
    """Received text, with control characters neutralised before it reaches the terminal."""
    return "".join(c if c.isprintable() else "?" for c in message.decode("utf-8", "replace"))


# --- one-terminal demos ---

def demo(args):
    alice, bob = identity.generate("alice"), identity.generate("bob")
    say("Long-term neutrosophic RSA keys (each side already holds the other's public key)")
    for pair in (alice, bob):
        say(f"  {pair.public.name:<6} {short(pair.public.id)}")

    a, b = Initiator(alice, bob.public), Responder(bob, alice.public)
    say("\nHandshake")
    m1 = a.hello()
    say(f"  1  alice -> bob    g^a                           {len(m1)} bytes")
    m2 = b.reply(m1)
    say(f"  2  bob -> alice    g^b, bob's signature          {len(m2)} bytes")
    m3, alice_session = a.finish(m2)
    say("     alice           bob's signature is valid, so she computes the shared secret")
    say(f"  3  alice -> bob    alice's signature             {len(m3)} bytes")
    bob_session = b.finish(m3)
    say("     bob             alice's signature is valid, so he computes the shared secret")

    say("\nAscon keys derived by each side (SHA-256 fingerprints, never the keys)")
    alice_sends, alice_receives = alice_session.key_fingerprints()
    bob_sends, bob_receives = bob_session.key_fingerprints()
    say(f"  alice -> bob    alice has {short(alice_sends)}")
    say(f"                  bob has   {short(bob_receives)}")
    say(f"  bob -> alice    alice has {short(alice_receives)}")
    say(f"                  bob has   {short(bob_sends)}")

    say("\nEncrypted exchange")
    for sender, receiver, route, reader, text in (
            (alice_session, bob_session, "alice -> bob", "bob", args.message),
            (bob_session, alice_session, "bob -> alice", "alice", args.reply)):
        record = sender.seal(text.encode("utf-8", "replace"))
        say(f"  {route}    on the wire  {record.hex()}")
        say(f"                  {reader + ' reads':<13}{printable(receiver.open(record))}")
    return 0


def attack(args):
    message, replacement = b"Pay 100 to Carol", b"Pay 900 to Eve"
    eve_reads, bob_accepts = attacks.unauthenticated_exchange(message, replacement)
    say("The gap: Diffie-Hellman and Ascon with nobody signing (the Assignment 3 setting)")
    say(f"  Alice sends    {message.decode()}")
    say(f"  Eve reads      {printable(eve_reads)}")
    say(f"  Bob accepts    {printable(bob_accepts)}      valid Ascon tag, nothing looks wrong")

    world, stopped, total = attacks.World(), 0, 0
    
    alice, bob = world.sessions()
    record = alice.seal(message)
    say("\nEve does nothing, she only passes the messages on")
    say(f"  Eve sees       {record.hex()}")
    say(f"  Bob reads      {printable(bob.open(record))}")
    for title, column, table in (
            ("The same network against the signed handshake", "shared secret",
             attacks.HANDSHAKE_ATTACKS),
            ("After an honest handshake, against the encrypted records", "",
             attacks.RECORD_ATTACKS)):
        say(f"\n{title}")
        say(f"  {'':<58}{'noticed by':<12}{'stopped at':<18}{column}".rstrip())
        for run, story, victim, expected in table:
            check, secrets_computed = attacks.stopped_by(run, world)
            total += 1
            stopped += check == expected
            outcome = ("never computed" if secrets_computed == 0 else "COMPUTED") if column else ""
            say(f"  {story:<58}{victim if check else '-':<12}{check or 'NOT STOPPED':<18}{outcome}"
                .rstrip())
    say(f"\n{stopped} of {total} attempts stopped where they should be.")
    return 0 if stopped == total else 1


# --- two (or three) terminals over TCP ---

def keygen(args):
    if not re.fullmatch(r"[A-Za-z0-9_-]+", args.name):
        raise identity.KeyFileError("a key name may use letters, digits, - and _")
    pair = identity.generate(args.name)
    public_path, private_path = identity.save(pair, args.dir)
    say(f"{public_path}   give this file to your peer")
    say(f"{private_path}   private: stays on this machine")
    say(f"fingerprint  {short(pair.public.id)}")
    return 0


def load_keys(args):
    me, peer = identity.load_private(args.key), identity.load_public(args.peer)
    say(f"I am {me.public.name}   {short(me.public.id)}")
    say(f"peer {peer.name}   {short(peer.id)}   (compare with your peer out of band)")
    return me, peer


def listen(args):
    me, peer = load_keys(args)
    with socket.create_server((args.host, args.port)) as server:
        say(f"listening on {args.host}:{server.getsockname()[1]}")
        sock, _ = server.accept()
    with sock:
        side = Responder(me, peer)
        sock.sendall(side.reply(wire.read_frame(sock)))
        return chat(sock, side.finish(wire.read_frame(sock)), peer)


def connect(args):
    me, peer = load_keys(args)
    with socket.create_connection((args.host, args.port)) as sock:
        side = Initiator(me, peer)
        sock.sendall(side.hello())
        m3, session = side.finish(wire.read_frame(sock))
        sock.sendall(m3)
        return chat(sock, session, peer)


def chat(sock, session, peer):
    """Send lines from stdin and print what arrives, until both sides have said goodbye."""
    say(f"{peer.name}'s signature is valid. Channel is up: type to send, /quit to finish.")
    lock = threading.Lock()         # sealing and sending together keeps records in nonce order
    done = threading.Event()

    def send_line(line):
        with lock:
            if not done.is_set():
                sock.sendall(session.seal(line.encode("utf-8", "replace")))

    def goodbye():
        with lock:
            if not done.is_set():
                done.set()
                sock.sendall(session.seal_close())

    def pump_stdin():
        try:
            for line in sys.stdin:
                line = line.rstrip("\r\n")
                if line == "/quit":
                    break
                try:
                    send_line(line)
                except ValueError as error:
                    say(f"not sent: {error}")
            goodbye()
        except OSError:
            pass                    # the connection is gone; the reading side reports it

    threading.Thread(target=pump_stdin, daemon=True).start()
    while True:
        record = wire.read_frame(sock)
        if record is None:
            raise wire.ProtocolError("connection cut without a goodbye; messages may be missing")
        message = session.open(record)
        if message is None:
            goodbye()
            say(f"{peer.name} closed the channel")
            return 0
        say(f"{peer.name}> {printable(message)}")


def mitm(args):
    own_value = attacks.eve_public()
    tamper = {
        "none": {},
        "swap-a": {1: ("swapped g^a for my own", lambda m: attacks.with_dh_value(m, own_value))},
        "swap-b": {2: ("swapped g^b for my own", lambda m: attacks.with_dh_value(m, own_value))},
        "flip-b": {2: ("flipped one bit of g^b", attacks.flip_dh_bit)},
    }[args.tamper]

    with socket.create_server((args.host, args.port)) as server:
        say(f"eve: waiting on {args.host}:{server.getsockname()[1]}")
        caller, _ = server.accept()
    with caller, socket.create_connection((args.target_host, args.target_port)) as target:
        for number, source, sink in ((1, caller, target), (2, target, caller), (3, caller, target)):
            message = wire.read_frame(source)
            if message is None:
                say(f"eve: they hung up instead of sending message {number}. I got nothing.")
                return 0
            note, change = tamper.get(number, ("passed on untouched", lambda m: m))
            sink.sendall(change(message))
            say(f"eve: message {number}, {len(message)} bytes: {note}")

        def relay(source, sink, label):
            while (record := wire.read_frame(source)) is not None:
                say(f"eve: {label} {record.hex()}")
                sink.sendall(record)

        other_way = threading.Thread(target=relay, args=(target, caller, "<-"), daemon=True)
        other_way.start()
        relay(caller, target, "->")
        other_way.join(timeout=2)
    return 0


def parse(argv):
    parser = argparse.ArgumentParser(prog="channel.py", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True, metavar="command")

    def command(function, summary):
        sub = commands.add_parser(function.__name__, help=summary, description=summary)
        sub.set_defaults(run=function)
        return sub

    sub = command(demo, "handshake and encrypted exchange in one terminal")
    sub.add_argument("--message", default="Meet at the north gate at six", help="what Alice sends")
    sub.add_argument("--reply", default="Got it", help="what Bob answers")

    command(attack, "Eve tries to break in")

    sub = command(keygen, "make a long-term key pair")
    sub.add_argument("name")
    sub.add_argument("--dir", default="keys", help="where to put it (default: keys)")

    for function, summary in ((listen, "wait for a peer, then chat"),
                              (connect, "connect to a peer, then chat")):
        sub = command(function, summary)
        me, peer = ("bob", "alice") if function is listen else ("alice", "bob")
        sub.add_argument("--key", default=f"keys/{me}.key", help="your own .key file")
        sub.add_argument("--peer", default=f"keys/{peer}.pub", help="your peer's .pub file")
        sub.add_argument("--host", default="127.0.0.1")
        sub.add_argument("--port", type=int, default=PORT)

    sub = command(mitm, "sit between the two and interfere")
    sub.add_argument("--tamper", choices=("none", "swap-a", "swap-b", "flip-b"), default="swap-b")
    sub.add_argument("--host", default="127.0.0.1")
    sub.add_argument("--port", type=int, default=MITM_PORT, help="where the victim connects")
    sub.add_argument("--target-host", default="127.0.0.1")
    sub.add_argument("--target-port", type=int, default=PORT, help="where the real peer listens")
    return parser.parse_args(argv)


def main(argv=None):
    # Let Ctrl-C end the program at once. Python on Windows would otherwise ignore it for as long
    # as the program is waiting on a socket.
    signal.signal(signal.SIGINT, signal.SIG_DFL)
    for stream in (sys.stdin, sys.stdout):
        stream.reconfigure(encoding="utf-8", errors="replace")
    args = parse(argv)
    try:
        return args.run(args)
    except (HandshakeError, RecordRejected) as error:
        print(f"REJECTED: {error}", file=sys.stderr, flush=True)
        return 1
    except wire.ProtocolError as error:
        print(f"aborted: {error}", file=sys.stderr, flush=True)
        return 1
    except (identity.KeyFileError, OSError) as error:
        print(f"error: {error}", file=sys.stderr, flush=True)
        return 2


if __name__ == "__main__":
    status = main()
    sys.stdout.flush()
    os._exit(status)                # a thread may still be blocked reading stdin; do not wait for it
