"""Violence classifier: MViT-v2-S video transformer, fine-tuned on RWF-2000, SCVD, RLVS and DCSASS.

Input is a list of RGB uint8 frames (any size, any count >= 1) covering about 1.5-5 seconds.
Preprocessing lives here so training and serving can never drift apart.
"""
import math

import cv2
import numpy as np
import torch
import torch.nn as nn
import torchvision.models.video as tv

N_FRAMES = 16
SIZE = 224


class ViolenceClassifier:
    def __init__(self, weights_path: str, device: str | None = None):
        self.device = device or ("cuda" if torch.cuda.is_available() else "cpu")
        ckpt = torch.load(weights_path, map_location="cpu", weights_only=True)
        self.model = tv.mvit_v2_s(weights=None)
        self.model.head = nn.Sequential(nn.Dropout(0.5), nn.Linear(768, 1))
        self.model.load_state_dict({k: v.float() if v.is_floating_point() else v for k, v in ckpt["model"].items()})
        self.model.to(self.device).eval()
        # Shift so the threshold tuned on validation data becomes 0.5, the app's default.
        t = float(ckpt["threshold"])
        self.shift = math.log(t / (1 - t))

    @staticmethod
    def sample(frames) -> np.ndarray:
        idx = np.linspace(0, len(frames) - 1, N_FRAMES).round().astype(int)
        return np.stack([cv2.resize(np.asarray(frames[i]), (SIZE, SIZE), interpolation=cv2.INTER_AREA) for i in idx])

    @torch.no_grad()
    def score_clips(self, clips: np.ndarray, batch: int = 4) -> list[float]:
        """uint8 (B, 16, 224, 224, 3) RGB clips -> calibrated scores; >= 0.5 means violence."""
        scores = []
        for k in range(0, len(clips), batch):
            x = torch.from_numpy(np.ascontiguousarray(clips[k:k + batch])).to(self.device).permute(0, 4, 1, 2, 3).float() / 255
            x = (x - 0.45) / 0.225
            # average with the mirrored clip, as in evaluation
            p = (torch.sigmoid(self.model(x)) + torch.sigmoid(self.model(x.flip(4)))) / 2
            logit = torch.logit(p[:, 0].double(), eps=1e-6) - self.shift
            scores += torch.sigmoid(logit).cpu().tolist()
        return scores

    def predict(self, frames) -> float:
        return self.score_clips(self.sample(frames)[None])[0]
