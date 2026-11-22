import hashlib
import hmac
import re
from dataclasses import dataclass
from functools import lru_cache

from serve import error, reply, run

LANES = 13
WORD = 8
SIZE = 3072
LANGUAGES = ("en", "fr")


def rotate(data, shift):
    offset = (shift % LANES) * WORD
    return data[offset:] + data[:offset]


def xor(left, right):
    return bytes(a ^ b for a, b in zip(left, right, strict=True))


@dataclass(frozen=True)
class Edition:
    parent: str
    shift: int
    fragments: tuple
    body: bytes
    tag: str


@lru_cache(maxsize=32)
def survey(case):
    rng = case.rng()
    names = [f"{number:012x}" for number in rng.sample(range(1 << 48), 17)]
    rng.shuffle(names)
    stripes = [rng.randbytes(LANES * WORD) for _ in names]
    orientation = [rng.randrange(LANES) for _ in names]
    rings = [list(range(6)), list(range(6, 11)), list(range(11, 17))]
    for ring in rings:
        rng.shuffle(ring)
    editions = {}
    for group, ring in enumerate(rings):
        gateway = ring[0]
        next_ring = rings[(group + 1) % len(rings)]
        for position, index in enumerate(ring):
            for language in LANGUAGES:
                correction = 0
                if language == "en":
                    parent = ring[(position + 1) % len(ring)]
                elif index == gateway:
                    parent = rng.choice(next_ring[1:])
                    correction = int(group == len(rings) - 1)
                else:
                    parent = ring[(position - 1) % len(ring)]
                    if parent == gateway:
                        parent = ring[-1]
                shift = (orientation[index] - orientation[parent] + correction) % LANES
                delta = xor(stripes[index], rotate(stripes[parent], shift))
                high, low = rng.randrange(1500, 2600), rng.randrange(130, 1100)
                fragments = (high, low) if rng.randrange(2) else (low, high)
                sheet = bytearray(rng.randbytes(SIZE))
                for half, start in enumerate(fragments):
                    sheet[start:start + 52] = delta[half * 52:(half + 1) * 52]
                body = bytes(sheet)
                tag = '"' + hashlib.sha256(body).hexdigest()[:32] + '"'
                editions[names[index], language] = Edition(names[parent], shift, fragments, body, tag)

    first = rng.choice(rings[0][1:])
    anchor_lane = rng.randrange(LANES)
    strip = stripes[first]
    start = {"entry": f"/archive/{case.token}/{names[first]}",
             "reference": {"record": names[first], "lane": anchor_lane,
                           "value": strip[anchor_lane * WORD:(anchor_lane + 1) * WORD].hex()}}
    proof = hashlib.sha256(
        b"".join(stripe for _, stripe in sorted(zip(names, stripes, strict=True)))
    ).hexdigest()
    return start, editions, proof


def select_language(header):
    choices = []
    for position, item in enumerate(header.split(",")):
        name, *params = item.strip().lower().split(";")
        language = name.split("-")[0]
        if language not in LANGUAGES:
            continue
        weight = next((param.strip()[2:] for param in params if param.strip().startswith("q=")), "1")
        try:
            weight = float(weight)
        except ValueError:
            continue
        if 0 < weight <= 1:
            choices.append((weight, -position, language))
    return max(choices)[2] if choices else "en"


def parse_range(header, size):
    match = re.fullmatch(r"bytes=([0-9]{0,10})-([0-9]{0,10})", header.strip())
    if not match or not any(match.groups()):
        return None
    first, last = match.groups()
    if not first:
        suffix = int(last)
        return (max(size - suffix, 0), size - 1) if suffix > 0 else ()
    start = int(first)
    end = min(int(last), size - 1) if last else size - 1
    return (start, end) if start <= end else ()


class Undertow:
    NAME = "Undertow"
    RESOURCE = "archive"

    def describe(self, case):
        return survey(case)[0]

    def read(self, case, name, request, method):
        language = select_language(request.get("Accept-Language", "en"))
        edition = survey(case)[1].get((name, language))
        if edition is None:
            return error("Буй отсутствует на плане.", 404)
        headers = {
            "ETag": edition.tag,
            "Vary": "Accept-Language",
            "Accept-Ranges": "bytes",
            "Content-Language": language,
        }
        validators = ",".join(request.get_all("If-None-Match", ())).strip()
        if any(tag.strip().removeprefix("W/") in ("*", edition.tag) for tag in validators.split(",")):
            if validators == edition.tag:
                headers.update({
                    "Link": f'</archive/{case.token}/{edition.parent}>; rel="derived-from"',
                    "X-Undertow-Shift": str(edition.shift),
                    "X-Undertow-Fragments": ",".join(f"{start}-{start + 51}" for start in edition.fragments),
                })
            return reply(status=304, content_type="application/octet-stream", **headers)

        if method == "GET" and request.get("If-Range", edition.tag) == edition.tag:
            portion = parse_range(request.get("Range", ""), len(edition.body))
            if portion == ():
                return reply(status=416, **(headers | {"Content-Range": f"bytes */{SIZE}"}))
            if portion is not None:
                start, end = portion
                headers["Content-Range"] = f"bytes {start}-{end}/{SIZE}"
                return reply(edition.body[start:end + 1], 206, "application/octet-stream", **headers)
        return reply(edition.body, 200, "application/octet-stream", **headers)

    def accept(self, case, answer):
        return (
            re.fullmatch(r"[0-9a-f]{64}", answer) is not None
            and hmac.compare_digest(answer, survey(case)[2])
        )


if __name__ == "__main__":
    run(Undertow())
