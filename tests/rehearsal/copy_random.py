"""Changing places with a live copy, with a power cut or a lost line at a random moment on a random server, again and again:
    python3 tests/rehearsal/copy_random.py [rounds] [seed]
After each round exactly one server must serve, never two at any moment, with everything a visitor was told is saved."""
import pathlib
import random
import sys
import time
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import machine  # noqa: E402
import test_copies  # noqa: E402

ROUNDS = int(sys.argv[1]) if len(sys.argv) > 1 else 3
SEED = int(sys.argv[2]) if len(sys.argv) > 2 else random.randrange(10 ** 6)


class Rounds(test_copies.CopyCase):
    def test_random_cuts(self):
        chance = random.Random(SEED)
        self.site()
        self.introduce()
        self.copy()
        here, there, saved, first = self.home, self.cloud, [], 1
        for number in range(ROUNDS):
            self.in_step(here, 90)
            self.until(lambda: not (self.set(there)['reseed'] or self.set(there)['error']), 60, 'the copy being complete')
            victim, kind, wait = chance.choice((here, there)), chance.choice(('power', 'power', 'line')), chance.uniform(.3, 8)
            writer = machine.Writer(self.world, first)
            process = there.start_api('copy.switch', {'id': test_copies.SET, 'move': '%016x' % (number + 1)})
            time.sleep(wait)
            if kind == 'power':
                victim.power_off()
                time.sleep(chance.uniform(.5, 25))
                victim.boot()
            else:
                for wire in self.world.wires.values():
                    wire.set('cut')
                time.sleep(chance.uniform(.5, 25))
                for wire in self.world.wires.values():
                    wire.set('up')
            self.until(lambda: process.poll() is not None or victim is there and kind == 'power', 150, 'the end of the job')
            self.until(lambda: sorted((self.set(m) or {}).get('role') for m in (here, there)) == ['primary', 'secondary'] and len(self.world.serving()) == 1
                       and self.world.visit()[0] == 200, 120, f'calm after round {number} (seed {SEED})')
            time.sleep(1)
            writer.end()
            first, saved = writer.n + 1, saved + writer.saved
            self.assertEqual(writer.two, 0)
            self.assertEqual(self.missing(saved, self.state()), {'big': [], 'lite': [], 'files': []})
            (server, _), = self.world.serving()
            print(f'  round {number}: {kind} cut on the {"old" if victim is here else "new"} primary after {wait:.1f} s; now on '
                  f'{"the new" if server is there else "the old"} one; {len(saved)} saves, none lost', flush=True)
            if server is there:
                here, there = there, here


if __name__ == '__main__':
    print('seed', SEED)
    unittest.main(argv=sys.argv[:1])
