# ark telnet

The world at telnet, hosted over hdgl:// by the rfOS golden-dome fabric + ZCHG Hole. Synesthesia: the same sealed say frame that rfOS speaks on every link carries a telnet visitor's line to the world, and the world's answer back.

Built from ZCHG Hole (its own keyed mix and session code, `src/hdgl_phimix.c`, `src/hdgl_substrate.c`, `src/hdgl_atoms.c`, unchanged) for [HDGL-Substrate-RF](https://github.com/stealthmachines/HDGL-Substrate-RF).

## What happens

1. A visitor telnets in. They are greeted, shown the links to the project, and given a visitor number.
2. Each line they type becomes the words `Q hdgl://world <visitor> <line>`, sealed exactly as rfOS's `say` seals them:
   - frame: `SAY1`, number, sender, length, the sealed words, a 16-byte tag
   - key: ZCHG Hole's session of the secret with nonce "SAY1"
   - seal: each byte plus phimix(key, ":yas" | number | sender), mod 256
   - tag: phimix(key, the frame before it)
3. The frame goes out on every link this host has:
   - **cable**: Ethernet type 0x88B5, kind 0x5A, a 2-byte length, then the frame. This is the Overlord cable, and rfOS opens a say frame from it as it would one off the air. The source address is a session address made at start, never the machine's.
   - **hdgl://**: the same frame, as it is, in a UDP datagram to another ark host. That host puts it on its cable and sends the world's answers back.
4. The world (rfOS's `hdgl://world`) answers on the link the line came by, as `A <i>/<m> hdgl://world <visitor> …`, then the text. Each part goes to that visitor.
5. Every hour, every visitor is shown the links again:
   - https://github.com/stealthmachines/HDGL-Substrate-RF
   - https://zchg.org/t/stealthmachines-hdgl-substrate-rf-a-whole-computer-from-power-on-to-the-radio/1314/1

All of these links are digital means. The default secret is the rf link's public one (`zchg-rf-link`), so anyone running rfOS can read these frames. `--secret` sets another, and both ends must use the same one. With the public secret, telnet listens on 127.0.0.1 only; with `--secret`, on every address.

The rfOS machine must have its Overlord hatch open (`overlord`) to hear the cable.

## Build and run (Linux)

```
make
sudo ./ark_telnet --cable eth1                  # a host wired to an rfOS machine
./ark_telnet --hdgl 192.168.0.77:4790           # a host with no wire: through one that has it
sudo ./ark_telnet --cable eth1 --listen-hdgl 4790
```

`--port` sets the telnet port (default 2323).

## Visitors (0.2)

- Each visitor's lines carry its own number, and each answer goes only to that visitor.
- A line longer than a say frame holds (203 characters) is refused whole, never cut.
- Lines: a burst of 10, then 2 a second (`--rate`). `exec` and `run`: once every 3 seconds for a visitor (`--runs`) and once a second for everyone together.
- A visitor quiet for 15 minutes is let go (`--idle`, in seconds).
- 4 visitors from one address at most (`--per-addr`).
- When a visitor quits, goes or is let go, the world is sent `exec-` for them, so a half-sent program is dropped.
- `./ark_telnet answer <visitor-hex> <text>` seals an answer frame (for tests).

Two commands check the seal on their own:

```
./ark_telnet seal 80000001 look     # one sealed frame, in hex
./ark_telnet open <hex>             # open one frame, print its words
```

## Tested

- A frame sealed by this code went to an H81 running rfOS by cable. The world answered `look` in 12 parts and `e` in 1 part, and this code opened them all.
- Telnet locally: the greeting, the links, a line, and `quit`.
- `python3 tests/visitors.py ./ark_telnet`: 13 checks against a stand-in world on this machine (an hdgl:// peer that answers each line): three visitors at once each hear only their own answers, a 250-character line refused and a 203-character one sent, a flood of 40 lines (10 sent), two `exec`s in a row (one sent), `exec-` on `quit` and on a dropped connection, the fifth visitor from one address turned away, the idle timeout, 127.0.0.1 only with the public secret, and frames that open only with the same `--secret`.
- The real loop, on an H81 running rfOS gate9i with a private secret: ark telnet in WSL, `--hdgl` to a relay on the Windows side of the same PC that put each frame on the cable to the H81 and back. `send_holyc_to_ark.py` with `fib_768_bench.HC` got all 5 exports, exact. Two visitors at once each sent a 4-line `exec+` program and each got its own 29 numbers, exact, and none of the other's.

Not tested yet: `--cable` from a Linux host wired to the machine (WSL has no raw wire; the relay stood in for it), the hdgl:// relay between two separate hosts, and telnet open to the internet.

## License

See [LICENSE](LICENSE) and [COPYRIGHT.html](COPYRIGHT.html) (carried over from ZCHG Hole).
