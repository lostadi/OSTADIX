# The pox link

A serial line sometimes changes a bit or loses a byte. The pox link carries
numbered messages over such a line. When one arrives damaged, the receiver works
out what it most likely said, marks that as a guess, starts working with it, and
tells the sender how it read it. The sender still has the message, so a moment
later the guess is confirmed or corrected. Nothing stops in the meantime, and
nothing is corrected in silence.

Both ends run the same O-core source. It needs no operating system, library,
allocator or interrupt.

| Module | What it does |
|---|---|
| [`pox.oc`](../ocore/runtime/common/pox.oc) | The ledger: which guesses are open, how likely each is wrong, and what rests on them |
| [`pox_frame.oc`](../ocore/runtime/common/pox_frame.oc) | What a message looks like on the wire |
| [`pox_repair.oc`](../ocore/runtime/common/pox_repair.oc) | Works out what a damaged message most likely said, and how likely that is to be wrong |
| [`pox_link.oc`](../ocore/runtime/common/pox_link.oc) | The conversation: numbers, answers, repeats and restarts |

## Pox

A repair can be wrong, and nothing in the damaged copy says whether it is. So a
repaired value is never passed off as the original. It is a *pox*:

- It carries the risk that it is wrong, in parts per billion. That is never zero.
- Whatever is worked out from it rests on the same repair, and is pox too.
- Whoever has the original can settle it. If the repair was right, the value is
  *pocked* and the doubt is gone. If it was wrong, the ledger names every result
  that has to be worked out again.

A value carries a set: a 64-bit word with one bit for each repair that it rests
on. Combining values combines their sets with an OR, so a repair that reaches a
result by two routes still counts once. The risk is always worked out from the
set.

Each use decides how much risk it accepts:

```text
let set: u64 = left_set | right_set;
if pox_judge(ledger, set, 1000) == POX_GO { ... }   // one in a million will do
```

| Answer | Meaning |
|---|---|
| `POX_GO` | The risk is low enough for this use. |
| `POX_WAIT` | It is not, but a check that is still to come may lower it. |
| `POX_IMPASSE` | It is not, and no check can lower it enough. Somebody has to decide. |
| `POX_REDO` | The value rests on a repair that was wrong. |

`pox_accept(ledger, set, who)` lets the value through and records who took the
risk. The value stays pox, with the risk that it had.

## The conversation

```text
Mac Mini                                     board
7  run test gic_timer 07   -->               one bit changes on the way
                                             reads it, starts the test
                           <--               7  read as F, changing bit 41
7  yes, F                  -->               now the order is pocked
                           <--               7  received, F
```

F is a fingerprint, a second checksum that the repair did not have to satisfy.
If it does not fit, the sender sends the message again. The board then learns
that it read the order wrong, and which results rest on that.

- **The race.** If a copy cannot be read on the spot, the board asks for the
  message and goes on searching. Whichever comes first is used.
- **Messages without a copy.** A sender can send a message without keeping it.
  Asking for it again brings nothing, so the search in the damaged copy is all
  there is. Nobody can confirm what it finds, so the message stays pox.
- **Pox that travels.** The board can send a result before its order has been
  confirmed. The result brings its risk along and is pox at the other end too.
  The board holds back its yes until it is sure of the order. If the order was
  read wrong, the program amends the result.
- **Answers.** Every answer names the fingerprint of the message that it is
  about, and counts only if that fits. So an answer that is left over from before
  a restart does not count, and one that arrives damaged can be used all the
  same.
- **Restarts.** Each end begins with a hello that names its session and says
  whether it knows the other end. A new session, or one that no longer knows this
  end, means that the other end has restarted. Its program is gone, so this
  program is told which of its messages are in doubt, and both ends count from one
  again. What a program sends before it has heard of a restart goes nowhere. So an
  answer to one program never reaches the one after it.

A new message goes out as soon as the one before it has been read. It does not
wait until that reading is confirmed.

## Use

```text
static mut LINK: [u64; 4096] = [0; 4096];
static mut LEDGER: [u64; 1024] = [0; 1024];

let ledger: *mut PoxLedger = (&mut LEDGER[0]) as *mut PoxLedger;
pox_ledger_clear(ledger);
let link: *mut PoxLink = pox_link_start(&mut LINK[0], 4096, ledger, session, patience);
loop {
    // Every byte that has come in:
    pox_link_receive(link, byte);
    pox_link_tick(link, now);
    pox_link_work(link, 200);
    while pox_link_next(link, &mut event, &mut content[0]) { ... }
    // As long as the port takes another byte, until this returns POX_IDLE:
    pox_link_transmit(link)
}
```

- `session` should differ from the one before a restart. A clock, a random number
  or a counter that survives the restart will do. With the same number, the
  restart is noticed all the same, but what was meant for the program before it
  may reach the one after it.
- Throw away what the port still holds from before the program started.
- `now` can count anything that never runs backwards.
- `patience` is how long to wait for an answer, in the units of `now`. It has to
  outlast the longest message, the report on it and the work in between. At
  115,200 baud, 50 ms is enough.
- Taking in the last byte of a damaged message can take milliseconds. An interrupt
  handler should queue bytes and leave `pox_link_receive` to the main loop.
- `pox_link_send(link, content, length, one_shot, set)` takes up to 240 bytes and
  returns the number of the message. Zero means that there is no room for it now.
  `set` is what the content rests on.

What a program is told:

| Event | Meaning | What to do |
|---|---|---|
| `POX_ARRIVED` | A message. If `set` is not zero, it is pox. | Use it, and pass `set` on to whatever is worked out from it. |
| `POX_POCKED` | The repairs in `set` were right. | Judge again whatever was waiting. |
| `POX_CORRECTED` | This is what the message really says. `wrong` was not right. | Redo what rests on `wrong`, amend what was sent, then `pox_release(ledger, wrong)`. |
| `POX_ABANDONED` | Nobody can check the repairs in `set` any more. | Judge again whatever was waiting. |
| `POX_LOST` | `count` messages, from `number` on, that no copy was kept of. One of them can still arrive late, as pox. | |
| `POX_STARTED` | The other end has started, or started again, and numbers begin at one. `count` messages, from `number` on, were still meant for it as it was before, and went nowhere. | Whatever it has not answered is over. Judge again whatever was waiting. |
| `POX_FORGOTTEN` | The other end restarted before it had confirmed this message. | Find out whether it acted on it. To send it again, wait for `POX_STARTED`. |
| `POX_SILENT` | The other end still has to answer this message, and nothing legible has come in for 64 times the patience. The link goes on trying. | |
| `POX_REPAIRED`, `POX_MISREAD` | The other end read this message from a damaged copy, rightly or wrongly. | Nothing. These are left out if the program is far behind. |

A program that has no room for another message can leave its events where they
are. The link holds up to 16 messages for it, and the other end holds the rest.
Should the other end restart in the meantime, the program does not get stuck:
`pox_link_send` goes on taking what it has to say, and `POX_STARTED` then tells it
which messages went nowhere.

`pox_note(ledger, id, set)` keeps track of a result, and `pox_next_redo` walks
over the ones that have to be redone. The link notes the messages that it sends.
`pox_link_sent` says which message a result stands for, and `pox_link_amend`
replaces what that message says.

The ledger holds 64 repairs and 128 results. The places of confirmed repairs are
given out again. The place of a wrong repair, or of one that nobody can check, is
free after `pox_release`. While the ledger is full, damaged messages are asked
for again instead of being repaired.

[`worker.oc`](../tests/fixtures/ocore_pox_link/worker.oc) is a complete program
that carries out orders, with
[`line_virt.oc`](../tests/fixtures/ocore_pox_link/line_virt.oc) as its main loop
on a board without an operating system.

## On the wire

```text
0 | body, its zero bytes taken out | five checksum bytes | 0
```

A zero byte means that a message ends here, and nothing else. So a lost or
damaged byte costs its own message and none of the ones behind it. The zero bytes
of the body are taken out by consistent overhead byte stuffing: each block opens
with the distance to the next one.

The checksum is CRC-32C over the bytes as they travel. It is sent seven bits to a
byte under a top bit that is always one, so that it holds no zero byte either.

A body starts with one byte that says what it is, and the number of the message
that it is about as four bytes, lowest first:

| First byte | What follows |
|---|---|
| 1 | A message: its content. Number 0 is the hello: the session (8 bytes), how many conversations it has begun before (4), and whether it knows the other end by now (1). |
| 1 + 0x40 | A message of which no copy was kept |
| 1 + 0x20 | A message that rests on pox: its risk (4 bytes), then the content. Both flags can be set. |
| 2 | Received: fingerprint. If it was a hello, also the session of the end that says this (8 bytes). |
| 3 | Read from a damaged copy: fingerprint of the reading, then the number of each changed bit (2 bytes each, eight at most) |
| 4 | "What was that? I am waiting for this number." |
| 5 | Yes: fingerprint |
| 6 | Nobody can check the content any more: fingerprint |

A fingerprint is the CRC-32 of the message as it travels, checksum included.
Around the content of an ordinary message there are 13 bytes, and a receipt is 17
bytes long.

## How a damaged message is read

Each bit on the wire changes the checksum in its own fixed way. So a damaged copy
is off by the XOR of what its changed bits did, and the search flips bits of the
copy until nothing is left over. The last flip never has to be guessed. A table
says which bit explains what is left, if one does.

One, two and three changed bits are tried in order. Beyond that the search
wanders: it flips bits at random, and at every step it may start again from the
damaged copy. That keeps it near the copy, where the message has to be. It starts
again once in as many steps as there are flips to guess, which finds them
soonest.

Any two messages of one length differ in at least six bits, and always in an even
number. For the longest message that is checked in full by the tests. So one or
two changed bits always lead back to the message, unless more was damaged than
that. At three, another message can be just as near. Then nothing tells the two
apart, and neither is used.

A reading is used if it is more likely right than wrong. The risk weighs it
against everything else that could have led to this copy: messages just as near,
messages further away, and damage of another kind, such as a lost byte, that
looks like this by chance. How often bits change and bytes get lost starts as an
assumption, one in 1,000 each, and then follows what the line does. If it never
becomes clear what happened to a copy, that counts as both.

This is how often the readings were wrong, and how often their risk said that they
would be, when two links sent each other random bytes:

| Content | Line | Read from a damaged copy | Wrong | Wrong, by their risk |
|---|---|---|---|---|
| 240 bytes | 1 bit in 500 changes | 2,241 | 102 | 132 |
| 100 bytes | 1 bit in 250 changes | 2,273 | 25 | 52 |
| 100 bytes | The same, and 1 byte in 5,000 is lost | 2,249 | 28 | 53 |
| 21 bytes | 1 bit in 100 changes | 2,181 | 1 | 14 |
| 21 bytes | 1 bit in 60 changes | 2,324 | 7 | 58 |

So the risk errs on the high side. It counts every neighbor of the damaged copy
that would have the right checksum, even if its head or its framing makes no sense
and it could never be used. Of a short message, most neighbors are like that.

An order of 21 bytes with one or two changed bits is read in less than 0.4 ms on
a Cortex-A55 at 1.4 GHz, and one with three in about 4 ms. At 115,200 baud, asking
for it again takes about 4 ms as well. This is how long two programs took to
exchange 200 orders and their answers at that speed:

| Line | With the search | Only asking again |
|---|---|---|
| Clean | 1.1 s | 1.1 s |
| 1 bit in 1,000 changes | 1.5 s | 2.4 s |
| The same, and 1 byte in 2,000 is lost | 1.6 s | 2.6 s |
| 1 bit in 300 changes | 2.8 s | 9.5 s |

## Limits

- A lost byte is not repaired. The message is sent again.
- Damage that leaves the checksum right passes for a sound message at first. That
  happens to about one damaged message in four billion. If only the content was
  damaged and a copy is kept, the fingerprint in the receipt gives it away, and
  the message is corrected. Otherwise nobody finds out. If the number was damaged,
  the link may also have to be started again.
- The link guards against damage. It does not guard against anybody who writes
  messages on purpose.
- After a restart, the link cannot know whether the other end acted on a message.
  It says which ones are in doubt. `POX_FORGOTTEN` names those that had not been
  confirmed. A confirmed one can still have been lost with the program that was
  to act on it.
- Only the program at the other end can say that an order was carried out. A
  receipt says that it arrived.
- At most eight messages can be on their way in each direction. After four billion
  messages the link has to be started again.
- One processor at a time may use a link or a ledger.

## Checks

```sh
cargo test --test ocore_pox_link
```

The tests compile the modules with `ocorec` into small executables for x86-64,
AArch64 and RV64, damage what these say to each other, and compare the outcome
with checksums, distances and risks that they work out for themselves. What the
computer at hand cannot run is only built, unless one of these names an emulator:

| Variable | What it runs |
|---|---|
| `OCORE_TEST_QEMU_AARCH64` | The AArch64 executables, with `qemu-aarch64` |
| `OCORE_TEST_QEMU_RISCV64` | The RV64 executables, with `qemu-riscv64` |
| `OCORE_TEST_QEMU_SYSTEM_AARCH64` | A worker without an operating system, on the `virt` board of `qemu-system-aarch64`, with the board's serial port as the line. This also needs `clang` and `ld.lld`. |

On a Radxa Cubie A5E (Cortex-A55, Linux 7.3.10), the AArch64 executables gave the
same answers as the x86-64 ones in every test. All of this damage was made up. The
link has not been used over a real serial cable yet.
