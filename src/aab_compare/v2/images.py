from __future__ import annotations

import base64
import io
import struct
from typing import Any

import imagehash
import numpy as np
from PIL import Image, ImageCms, ImageOps
from scipy.ndimage import gaussian_filter  # type: ignore[import-untyped]

from .model import byte_hash, digest

MAX_FRAMES = 256
MAX_DECODED_PIXELS = 100_000_000
THUMB_SIZE = 32


def nine_patch(data: bytes) -> list[str]:
    chunks = []
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        position = 8
        while position + 12 <= len(data):
            size = struct.unpack_from(">I", data, position)[0]
            kind = data[position + 4 : position + 8]
            if kind in {b"npTc", b"npLb", b"npOl"}:
                chunks.append(
                    kind.decode() + ":" + byte_hash(data[position + 8 : position + 8 + size])
                )
            position += size + 12
    return sorted(chunks)


def image_data(data: bytes) -> dict[str, Any]:
    hashes, previews, durations, perceptual = [], [], [], []
    total_pixels = 0
    with Image.open(io.BytesIO(data)) as raw:
        count = getattr(raw, "n_frames", 1)
        if count > MAX_FRAMES:
            raise ValueError("image frame budget exceeded")
        loop = raw.info.get("loop", 0)
        icc = raw.info.get("icc_profile")
        profile = ImageCms.ImageCmsProfile(io.BytesIO(icc)) if icc else None
        dimensions = []
        for index in range(count):
            raw.seek(index)
            total_pixels += raw.width * raw.height
            if total_pixels > MAX_DECODED_PIXELS:
                raise ValueError("image decoded pixel budget exceeded")
            frame = ImageOps.exif_transpose(raw).convert("RGBA")
            if profile:
                alpha = frame.getchannel("A")
                converted = ImageCms.profileToProfile(
                    frame.convert("RGB"), profile, ImageCms.createProfile("sRGB"), outputMode="RGB"
                )
                assert converted is not None
                frame = converted.convert("RGBA")
                frame.putalpha(alpha)
            pixels = np.array(frame)
            pixels[pixels[:, :, 3] == 0, :3] = 0
            frame = Image.fromarray(pixels)
            hashes.append(byte_hash(pixels.tobytes()))
            dimensions.append(list(frame.size))
            durations.append(raw.info.get("duration", 0) if count > 1 else 0)
            # Premultiplication stops invisible RGB values influencing visual similarity.
            visual = pixels.astype(np.float64) / 255.0
            visual[:, :, :3] *= visual[:, :, 3:4]
            small = Image.fromarray(np.round(visual * 255).astype(np.uint8)).resize(
                (THUMB_SIZE, THUMB_SIZE), Image.Resampling.LANCZOS
            )
            previews.append(base64.b64encode(small.tobytes()).decode())
            perceptual.append(str(imagehash.phash(small.convert("RGB"))))
    patch = nine_patch(data)
    identity = [dimensions, hashes, durations, loop, patch]
    return {
        "pixel_hash": digest(identity),
        "dimensions": dimensions,
        "frames": len(hashes),
        "durations": durations,
        "loop": loop,
        "nine_patch": patch,
        "previews": previews,
        "phashes": perceptual,
    }


def visual_similarity(left: dict[str, Any], right: dict[str, Any]) -> float:
    if left["pixel_hash"] == right["pixel_hash"]:
        return 1.0
    if any(left[key] != right[key] for key in ("frames", "durations", "loop", "nine_patch")):
        return 0.0
    a_size, b_size = left["dimensions"][0], right["dimensions"][0]
    if abs(a_size[0] / a_size[1] - b_size[0] / b_size[1]) > 0.01:
        return 0.0
    if any(
        (int(a, 16) ^ int(b, 16)).bit_count() > 16
        for a, b in zip(left["phashes"], right["phashes"], strict=True)
    ):
        return 0.0
    scores = []
    for first, second in zip(left["previews"], right["previews"], strict=True):
        a = (
            np.frombuffer(base64.b64decode(first), np.uint8)
            .reshape(THUMB_SIZE, THUMB_SIZE, 4)
            .astype(np.float64)
            / 255
        )
        b = (
            np.frombuffer(base64.b64decode(second), np.uint8)
            .reshape(THUMB_SIZE, THUMB_SIZE, 4)
            .astype(np.float64)
            / 255
        )
        mu_a, mu_b = gaussian_filter(a, (1.5, 1.5, 0)), gaussian_filter(b, (1.5, 1.5, 0))
        var_a = gaussian_filter(a * a, (1.5, 1.5, 0)) - mu_a * mu_a
        var_b = gaussian_filter(b * b, (1.5, 1.5, 0)) - mu_b * mu_b
        cov = gaussian_filter(a * b, (1.5, 1.5, 0)) - mu_a * mu_b
        ssim = ((2 * mu_a * mu_b + 0.01**2) * (2 * cov + 0.03**2)) / (
            (mu_a**2 + mu_b**2 + 0.01**2) * (var_a + var_b + 0.03**2)
        )
        # Alpha and color must each agree; a matching alpha cannot hide different colors.
        channels = ssim[5:-5, 5:-5].mean(axis=(0, 1))
        scores.append(float(min(channels[:3].mean(), channels[3])))
    return max(0.0, min(0.999999, sum(scores) / len(scores)))
