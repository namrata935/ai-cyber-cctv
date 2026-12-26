# What changed in the AI part

This compares the violence detection on `main` (previous) with this branch (current).

## Summary

| | Previous | Current |
|---|---|---|
| Violence model | `cctvmodel.keras`: MobileNetV2 + LSTM | `violence_mvit.pth`: MViT-v2-S video transformer, pretrained on Kinetics-400 |
| Input | 15 frames, 128x128 | 16 frames over about 5 seconds, 224x224 |
| Training data | SCVD | RWF-2000, SCVD, Real Life Violence, DCSASS |
| Who decides "violence" | Keras model, then hand-written rules that could add or cancel an alarm | The video transformer only |
| People and skeletons | MediaPipe Pose (one person) | YOLOv8n-pose (everyone in view) |
| Uploaded videos | 15 frames taken from the whole file | Whole video scanned in overlapping 5-second windows, up to 10 minutes |
| AI offline or failed | Page could show "NORMAL / SECURE" | Page shows "NOT ANALYSED" |
| Accuracy shown | 92.4%, typed into the code | Read from `violence_metrics.json`, measured on held-out clips |
| Framework | TensorFlow + MediaPipe | PyTorch |

## Results

### Previous and current model on the same 400 clips

RWF-2000 official test split: 200 fights and 200 normal clips, 5 seconds each. Neither model trained on them.

| | Accuracy | Fights caught | False alarms on normal clips |
|---|---|---|---|
| Previous model, scaled as the app did it | 51.2% | 98.5% | 96.0% |
| Previous model, scaled as in its training notebook | 54.5% | 92.5% | 83.5% |
| **Current model** | **92.2%** | **92.0%** | **7.5%** |
| **Current model inside the whole app** | **90.8%** | **92.5%** | **11.0%** |

The previous model called almost everything violent, so about 50% is the same as guessing. These rows test the Keras model by itself, without the rules the old app ran after it.

The whole app has more false alarms than the model alone because it also raises an alarm for falls, and it samples frames slightly differently.

### Other tests of the current model

| Test | Result |
|---|---|
| RWF-2000, 2-second windows | 85.9% accuracy |
| SCVD test, whole videos (82) | 80.5% accuracy, 0% false alarms, 55.6% of violent videos caught |
| SCVD test, 2-second windows | 63.6% accuracy |
| Unseen shop footage without fighting (235 clips) | 3.4% false alarms |

### Why the old 92.4% could not be trusted

- The number was hard-coded in `ai_engine/training/evaluate.py`. It was not calculated from a test.
- In SCVD's `SCVD_converted_sec_split` folder, all 477 test clips also appear in the `Train` folder. A model tested there has already seen the answers. This is a fault in the dataset.

## What changed and why

### 1. The model
A video transformer looks at movement across the whole clip. The previous model turned each frame into features separately and then combined them. Starting from Kinetics-400, which contains human actions, also helps because the violence datasets are small.

### 2. Shop false alarms
The first version of the new model scored an ordinary shopping video 78% violent. DCSASS labels shop robberies as violence even when nobody is fighting, so the model had learned to be suspicious of shops.

It was retrained without those labels and with 633 non-violent shop and theft clips marked as normal. The shopping video was not used for training.

| | Before retraining | After |
|---|---|---|
| False alarms on unseen shop footage | 24.3% | 3.4% |
| Score for the shopping video | 78% (alarm) | 34% (needs review) |
| RWF-2000 accuracy | 92.2% | 92.2% |
| RWF-2000 fights caught | 94.0% | 92.0% |
| SCVD whole-video accuracy | 82.9% | 80.5% |

The cost is that it misses slightly more real violence.

### 3. YOLO kept, MediaPipe removed
- MediaPipe Pose tracks one person, so it cannot describe a fight.
- The current MediaPipe release no longer has the interface the code used. A fresh install silently fell back to a made-up pose.
- Hand-written strike and struggle rules made the results worse. This was measured on the 400 clips with the first version of the new model:

| Setup | Accuracy |
|---|---|
| Video model alone | 90.5% |
| + YOLO and MediaPipe rules | 89.0% |
| + the same rules with YOLO-pose skeletons | 77.5% |

YOLO now does what it is good at: showing who is involved and where, spotting falls, and finding bags, laptops and phones.

### 4. The "AI Gate" was removed
This rule cancelled alarms when people's movement looked calm. In a test on 80 clips it hid 29 of 40 real fights.

### 5. Backend (`model_server.py`, `ai_engine/`)
- New `POST /api/model/analyze-video` scans a full recording and returns a score for each window.
- Three results instead of two: clear, needs review, threat.
- Errors return an error code. They no longer return a "safe" result.
- YOLO now receives colours in the right order. Red and blue were swapped before.
- Incident and evidence IDs now match each other, and Reset Tracks works.

### 6. Website (AI Analysis page)
- Clickable timeline showing when violence happens in a recording.
- Live monitoring checks 5-second windows and shows the model's real scores.
- "Needs review" and "Not analysed" states.

## Main files

| File | Change |
|---|---|
| `ai_engine/models/violence_classifier.py` | New: loads and runs the video transformer |
| `ai_engine/models/person_pose.py` | New: YOLO-pose |
| `ai_engine/inference/scene_evidence.py` | New: describes who is involved; never decides |
| `ai_engine/cctv_ai_pipeline.py` | Rewritten |
| `ai_engine/models/pose_estimator.py` | Deleted (MediaPipe) |
| `src/components/vms/ViolenceTimeline.tsx` | New |
| `src/routes/ai-analysis.tsx`, `src/lib/threat-model.ts` | Updated |
| `tests/test_violence_api.py` | New |
| `notebooks/cctv-classification-v4.ipynb` | New: training notebook |

`cctvmodel.keras` is still in the repo for comparison, but the app no longer uses it.

## Running it

Use Python 3.12.

```
pip install -r requirements-model.txt
npm install
npm run model:serve
npm run dev
```

Run the last two in separate terminals. The YOLO weights download on first start. A GPU is optional: a check took about 0.3 seconds on the test GPU and about 1 second for the violence model alone on a CPU.

## Known limits

- It still makes mistakes: in the whole-app test, 11% of normal clips raised an alarm and 7.5% of fights were missed. A person should check the footage.
- It misses many violent videos in SCVD, the project's original dataset.
- Fall and theft detection have no accuracy figure, because there was no labelled footage for them. The fall rule fired on 2% of normal RWF-2000 clips.
- The "Simulate a threat" demo on the website is scripted. It does not use the model.
- The training notebook had a short trial run on a small sample. It has not been run in full on Kaggle, and a rerun will give slightly different numbers.
