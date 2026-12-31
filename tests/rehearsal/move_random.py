"""Moves with a power cut or a lost connection at a random moment on a random server, again and again:
    python3 tests/rehearsal/move_random.py [rounds] [seed]
After each round exactly one server must serve, never two at any moment, with everything a visitor was told is saved."""
import pathlib
import random
import sys
import time
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import machine  # noqa: E402
import test_move  # noqa: E402

ROUNDS = int(sys.argv[1]) if len(sys.argv) > 1 else 5
SEED = int(sys.argv[2]) if len(sys.argv) > 2 else random.randrange(10 ** 6)


class Rounds(test_move.MoveCase):
    def test_random_cuts(self):
        chance = random.Random(SEED)
        self.cloud.api('databases.setup')
        self.deploy()
        here, there, saved, first = self.home, self.cloud, [], 1
        for number in range(ROUNDS):
            ident = '%016x' % (number + 1)
            victim, kind, wait = chance.choice((here, there)), chance.choice(('power', 'power', 'connection')), chance.uniform(.5, 16)
            writer = machine.Writer(self.world, first)
            process = there.start_api('move.take', self.offer(old=here, new=there, ident=ident))
            time.sleep(wait)
            step = self.world.asked[-1] if self.world.asked else '-'
            if kind == 'power':
                victim.power_off()
                time.sleep(chance.uniform(.5, 35))
                victim.boot()
            else:
                self.world.down.add(victim.name)
                time.sleep(chance.uniform(.5, 35))
                self.world.down.clear()
            self.until(lambda: process.poll() is not None or victim is there and kind == 'power', 240, 'the end of the job')

            def calm():
                states = [(m.move(ident) or {}).get('state') for m in (here, there)]
                return states in (['offered', 'failed'], ['released', 'open']) and len(self.world.serving()) == 1 and self.world.visit()[0] == 200
            self.until(calm, 120, f'calm after round {number} (seed {SEED})')
            time.sleep(1)
            writer.end()
            first, saved = writer.n + 1, saved + writer.saved
            self.assertEqual(writer.two, 0)
            (server, _), = self.world.serving()
            self.everything(saved)
            print(f'round {number}: {kind} lost on the {"old" if victim is here else "new"} server after {wait:.1f} s ({step}); now on '
                  f'{"the new" if server is there else "the old"} one; {len(saved)} writes, none lost', flush=True)
            if server is there:
                here, there = there, here
            else:
                there.api('move.cancel', {'id': ident})
                here.api('move.cancel', {'id': ident})


if __name__ == '__main__':
    print('seed', SEED)
    unittest.main(argv=sys.argv[:1])
