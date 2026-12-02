# cigua-sdk (Python)

Write Cigua plugins in Python. Detectors subclass `cigua_sdk.Detector` and call `serve()`; scanners call `run_scanner(name, fn)`.

```python
from cigua_sdk import Detector, Detection, Result, serve

class MyDetector(Detector):
    name, version = "my-detector", "0.1.0"
    detection_ids = ["CG-PI-001"]     # ids from catalog/detections.yaml

    def detect(self, req):
        score = my_model(req.text)     # wrap an upstream project here
        return Result([Detection("CG-PI-001", score)]) if score > 0.5 else Result()

serve(MyDetector(), "0.0.0.0:50051")
```

Check it with `cigua plugin verify --endpoint localhost:50051`.

Generated stubs (`src/cigua/plugin/v1`) come from `contracts/proto` via `make proto-python`. Tests: `uv run --extra dev pytest`.
