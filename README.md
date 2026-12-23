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

All of these links are digital means. The default secret is the rf link's public one (`zchg-rf-link`), so anyone running rfOS can read these frames. `--secret` sets another, and both ends must use the same one.

The rfOS machine must have its Overlord hatch open (`overlord`) to hear the cable.

## Build and run (Linux)

```
make
sudo ./ark_telnet --cable eth1                  # a host wired to an rfOS machine
./ark_telnet --hdgl 192.168.0.77:4790           # a host with no wire: through one that has it
sudo ./ark_telnet --cable eth1 --listen-hdgl 4790
```

`--port` sets the telnet port (default 2323).

Two commands check the seal on their own:

```
./ark_telnet seal 80000001 look     # one sealed frame, in hex
./ark_telnet open <hex>             # open one frame, print its words
```

## Tested

- A frame sealed by this code went to an H81 running rfOS by cable. The world answered `look` in 12 parts and `e` in 1 part, and this code opened them all.
- Telnet locally: the greeting, the links, a line, and `quit`.

Not tested yet: the hdgl:// relay between two real hosts, and two visitors at once.

## License

See [LICENSE](LICENSE) and [COPYRIGHT.html](COPYRIGHT.html) (carried over from ZCHG Hole).
