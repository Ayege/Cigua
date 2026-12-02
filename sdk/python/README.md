# thureon-sdk (Python)

Write Thureon plugins in Python. Detectors subclass `thureon_sdk.Detector` and call `serve()`; scanners call `run_scanner(name, fn)`.

```python
from thureon_sdk import Detector, Detection, Result, serve

class MyDetector(Detector):
    name, version = "my-detector", "0.1.0"
    detection_ids = ["TH-PI-001"]     # ids from catalog/detections.yaml

    def detect(self, req):
        score = my_model(req.text)     # wrap an upstream project here
        return Result([Detection("TH-PI-001", score)]) if score > 0.5 else Result()

serve(MyDetector(), "0.0.0.0:50051")
```

Check it with `thureon plugin verify --endpoint localhost:50051`.

Generated stubs (`src/thureon/plugin/v1`) come from `contracts/proto` via `make proto-python`. Tests: `uv run --extra dev pytest`.
