"""Train on Almeida and Hidalgo's UCI SMS Spam Collection (CC BY 4.0)."""

import hashlib, io, sys, zipfile
from pathlib import Path
from urllib.request import urlopen
import joblib
from math import isfinite
from sklearn.pipeline import make_pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split

URL = "https://archive.ics.uci.edu/static/public/228/sms+spam+collection.zip"
SHA = "1587ea43e58e82b14ff1f5425c88e17f8496bfcdb67a583dbff9eefaf9963ce3"


def train(data):
    if hashlib.sha256(data).hexdigest() != SHA:
        raise ValueError("Unexpected dataset checksum")
    rows = (
        zipfile.ZipFile(io.BytesIO(data))
        .read("SMSSpamCollection")
        .decode()
        .splitlines()
    )
    samples = {}
    for line in rows:
        label, msg = line.split("\t", 1)
        samples[" ".join(msg.lower().split())] = label
    x, test, y, truth = train_test_split(
        list(samples),
        list(samples.values()),
        stratify=list(samples.values()),
        random_state=42,
        test_size=0.2,
    )
    model = make_pipeline(
        TfidfVectorizer(ngram_range=(1, 2), min_df=2),
        LogisticRegression(
            solver="liblinear", class_weight="balanced", random_state=42
        ),
    )
    model.fit(x, y)
    if not all(isfinite(v) for v in model[-1].coef_.flat) or not all(
        isfinite(v) for v in model.predict_proba(test).flat
    ):
        raise ArithmeticError("Non-finite model output")
    print(classification_report(truth, model.predict(test), digits=3))
    Path("instance").mkdir(exist_ok=True)
    target = Path("instance/model.joblib")
    temporary = target.with_suffix(".tmp")
    joblib.dump(model, temporary)
    temporary.replace(target)


if __name__ == "__main__":
    train(
        Path(sys.argv[1]).read_bytes()
        if len(sys.argv) > 1
        else urlopen(URL, timeout=45).read()
    )
