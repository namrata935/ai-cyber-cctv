"""
CCTV AI engine
- Violence: MViT-v2-S video transformer (violence_mvit.pth) makes the decision
- People and skeletons: YOLOv8n-pose shows who and where, and feeds the fall detector
- Objects: YOLOv8n, for the live view and the theft rule
"""

from . import models
from . import inference
from . import utils
from . import data
from . import training

__version__ = "2.1.0"
__all__ = ["models", "inference", "utils", "data", "training"]

