"""Two servers that switch by themselves, with something random going wrong again and again: a power cut, a lost line, the Monitor
away, or several at once, while a visitor saves all the time:
    python3 tests/rehearsal/takeover_random.py [rounds] [seed]
At no moment may the site run on both, and nothing PostgreSQL confirmed may be missing."""
import pathlib
import random
import sys
import time
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import machine  # noqa: E402
import test_copies  # noqa: E402
import test_takeover  # noqa: E402

ROUNDS = int(sys.argv[1]) if len(sys.argv) > 1 else 3
SEED = int(sys.argv[2]) if len(sys.argv) > 2 else random.randrange(10 ** 6)


class Rounds(test_takeover.TakeoverCase):
    def test_random_trouble(self):
        chance = random.Random(SEED)
        self.world.away = backup = chance.random() < .4                          # then only the record at Cloudflare decides
        self.auto(backup=backup)
        servers, saved, first = (self.home, self.cloud), [], 1
        for number in range(ROUNDS):
            self.until(lambda: any((self.set(m) or {}).get('in_step') for m in servers), 120, f'being in step before round {number} (seed {SEED})')
            writer, told = machine.Writer(self.world, first), []
            time.sleep(chance.uniform(0, 3))
            for _ in range(chance.choice((1, 1, 2))):
                m, kind = chance.choice(servers), chance.choice(('power', 'power', 'line', 'between', 'monitor', 'switch'))
                told.append(kind + ('' if kind in ('between', 'monitor') else ' of ' + m.name))
                if kind == 'power' and m.on:
                    m.power_off()
                elif kind == 'line':
                    self.world.line(m.name, False)
                elif kind == 'between':
                    for wire in self.world.wires.values():
                        wire.set(chance.choice(('cut', 'silent')))
                elif kind == 'monitor' and not backup:
                    self.world.away = True
                elif kind == 'switch' and m.on:
                    self.moves += 1
                    m.start_api('copy.switch', {'id': test_copies.SET, 'move': f'{self.moves:016x}'})
                time.sleep(chance.uniform(0, 6))
            time.sleep(chance.uniform(0, 45))
            for m in servers:
                self.world.line(m.name, True)
                if not m.on:
                    m.boot()
            for wire in self.world.wires.values():
                wire.set('cut')
                wire.set('up')
            self.world.away = backup
            self.until(lambda: sorted((self.set(m) or {}).get('role') for m in servers) == ['primary', 'secondary'] and len(self.world.serving()) == 1
                       and self.world.visit()[0] == 200, 120, f'calm after round {number} (seed {SEED}: {told})')
            time.sleep(1)
            writer.end()
            first, saved = writer.n + 1, saved + writer.saved
            self.assertEqual((self.watch.two, self.missing(saved, self.state())['big']), ([], []), f'seed {SEED}, round {number}: {told}')
            print(f'  round {number}{" (Cloudflare decides)" if backup else ""}: {", ".join(told)}; now on {self.world.serving()[0][0].name}; {len(saved)} saves, none lost', flush=True)


if __name__ == '__main__':
    print('seed', SEED)
    unittest.main(argv=sys.argv[:1])
