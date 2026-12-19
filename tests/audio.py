#!/usr/bin/python3
import os
import socket
import sys
from pathlib import Path

mode = sys.argv[1]
root = Path('/run/bundle-audio')
runtime = Path(os.environ['XDG_RUNTIME_DIR'])
assert not (runtime / 'pipewire-0').exists()
assert not (runtime / 'pulse/native').exists()
assert not Path('/dev/snd').exists()


def connect(name, allowed):
    path = root / name
    variable = 'BUNDLE_AUDIO_' + name.upper()
    stream = socket.socket(socket.AF_UNIX)
    stream.settimeout(5)
    if allowed:
        assert os.environ[variable] == str(path)
        stream.connect(str(path))
        return stream
    assert variable not in os.environ
    try:
        stream.connect(str(path))
        raise AssertionError(name)
    except FileNotFoundError:
        stream.close()


capture = connect('record', mode in ('capture', 'both', 'disconnect', 'hold'))
play = connect('playback', mode in ('play', 'both'))
if capture:
    reader = capture.makefile("rb")
    assert len(reader.read(4096)) == 4096
if mode in ('disconnect', 'hold'):
    import signal
    if mode == 'disconnect':
        reader.close()
        capture.close()
    print('ready', flush=True)
    signal.pause()
if play:
    # Alternating positive and negative stereo samples, 1 second at 48 kHz.
    play.sendall((b'\x00\x20' * 48 + b'\x00\xe0' * 48) * 1000)
    play.shutdown(socket.SHUT_WR)
if mode == 'both':
    import array
    for _ in range(96):
        block = reader.read(4096)
        assert len(block) == 4096
        samples = array.array('h', block)
        if max(samples) > 4000 and min(samples) < -4000:
            break
    else:
        raise AssertionError('missing loopback audio')
if play:
    assert play.recv(1) == b''
print('audio OK', mode)
