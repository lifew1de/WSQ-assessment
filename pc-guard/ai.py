"""On-device anomaly detection for PC Guard.

A small neural network (an autoencoder) learns to reproduce this computer's normal
behaviour. Behaviour it cannot reproduce is unusual, and the features with the largest
error say why. Only numbers and program/folder names are stored, and nothing is uploaded.
Samples are saved as JSON and the network is retrained from them, because loading a saved
(pickled) model that someone had tampered with could run their code.
"""
import math
import os
import re
import time
import warnings
from collections import Counter

import numpy as np
import psutil
from sklearn.exceptions import ConvergenceWarning
from sklearn.neural_network import MLPRegressor

KEEP = 5000            # newest samples used for training
RETRAIN_EVERY = 3600   # seconds
MIN_LAUNCHES = 300     # program launches to learn from before judging
MIN_LAUNCH_AGE = 86400  # and at least this many seconds since learning began
MIN_ACTIVITY = 480     # 30-second samples (4 hours of use) before judging


class Autoencoder:
    def __init__(self, rows, floors):
        data = np.asarray(rows, float)
        self.center = data.mean(axis=0)
        # The floor keeps never-changing features usable: a first-ever change stands out.
        self.scale = np.maximum(data.std(axis=0), floors)
        scaled = self._scaled(data)
        width = data.shape[1]
        self.net = MLPRegressor(hidden_layer_sizes=(width * 2, max(2, width // 2), width * 2),
                                activation="tanh",
                                alpha=1e-3, early_stopping=True, max_iter=300, random_state=0)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", ConvergenceWarning)
            self.net.fit(scaled, scaled)
        errors = ((self.net.predict(scaled) - scaled) ** 2).mean(axis=1)
        # A low quantile with a wide margin: a few oddities seen while learning must not
        # raise the limit so far that new oddities are hidden.
        self.limit = max(3 * float(np.quantile(errors, 0.98)), 0.05)

    def _scaled(self, data):
        return np.clip((data - self.center) / self.scale, -20, 20)

    def judge(self, row):
        """Return (score, feature numbers by blame). A score above 1 is unusual."""
        scaled = self._scaled(np.asarray([row], float))
        errors = (self.net.predict(scaled)[0] - scaled[0]) ** 2
        return float(errors.mean()) / self.limit, [int(i) for i in np.argsort(-errors)]


class Learner:
    """Collects samples of one kind, trains on them and judges new ones."""
    def __init__(self, kind, labels, floors, minimum, state, age=0):
        self.kind, self.labels, self.floors, self.minimum = kind, labels, floors, minimum
        self.samples = state.get(kind, [])[-KEEP:]
        self.started, self.age = state.get(kind + "_started", time.time()), age
        self.accepted = state.get(kind + "_accepted", [])
        self.model, self.trained_at = None, 0

    def ready(self):
        return len(self.samples) >= self.minimum and time.time() - self.started >= self.age

    def progress(self):
        done = min(len(self.samples) / self.minimum, (time.time() - self.started) / self.age if self.age else 1)
        return "ready" if self.ready() else f"learning, {int(100 * done)}%"

    def rows(self):
        return self.samples

    def row(self, sample):
        return sample

    def train_if_due(self):
        if self.ready() and (self.model is None or time.monotonic() - self.trained_at > RETRAIN_EVERY):
            first = self.model is None
            self.model = Autoencoder(self.rows(), self.floors)
            self.trained_at = time.monotonic()
            return first
        return False

    def judge(self, sample):
        """Return (score, reason). Unusual samples are not learned unless accepted."""
        if self.model:
            score, blame = self.model.judge(self.row(sample))
            if score > 1 and not self.was_accepted(sample):
                return score, ", ".join(self.labels[i] for i in blame[:2])
        self.add(sample)
        return 0, ""

    def was_accepted(self, sample):
        """True if the user accepted something with the same names and similar numbers."""
        names = len(sample) - sum(isinstance(value, (int, float)) for value in sample)
        return any(sample[:names] == other[:names] and
                   all(abs(a - b) <= 2 * floor for a, b, floor in
                       zip(sample[names:], other[names:], self.floors[names:]))
                   for other in self.accepted)

    def add(self, sample):
        self.samples.append(sample)
        del self.samples[:-KEEP]


GUID = r"\{?[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\}?"


def entropy(text):
    counts = Counter(text)
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values()) if text else 0.0


class LaunchLearner(Learner):
    """Learns which programs normally start here, from where, by what, and how."""
    LABELS = ["a program rarely or never seen here", "started by an unusual parent program",
              "running from an unusual folder", "unusual command length", "random-looking command",
              "unusually long encoded text in the command", "unusual symbols in the command",
              "internet address in the command", "runs from a downloads/temporary folder"]
    FLOORS = [0.15, 0.15, 0.15, 0.5, 0.5, 0.5, 0.05, 0.25, 0.25]

    def __init__(self, state):
        super().__init__("launches", self.LABELS, self.FLOORS, MIN_LAUNCHES, state, MIN_LAUNCH_AGE)
        self.recount()

    @staticmethod
    def sample(name, exe, command, parent, risky):
        folder = re.sub(GUID, "#", os.path.dirname(exe).lower())  # random ids and
        folder = re.sub(r"\d+", "#", folder)                       # version numbers change
        name, parent = name.lower(), parent.lower()
        symbols = sum(not c.isalnum() and not c.isspace() for c in command) / max(len(command), 1)
        longest = max(map(len, re.findall(r"[A-Za-z0-9+=]{16,}", command)), default=0)
        return [name, f"{parent}>{name}", folder, math.log1p(len(command)), entropy(command[:4000]),
                math.log1p(longest), symbols, float("://" in command), float(risky)]

    def recount(self):
        self.counts = [Counter(s[i] for s in self.samples) for i in range(3)]

    def row(self, sample):
        # 1 = never seen; anything seen while learning is far lower, however rare.
        seen = (self.counts[i][sample[i]] for i in range(3))
        return [0.3 / count if count else 1.0 for count in seen] + sample[3:]

    def rows(self):
        self.recount()
        return [self.row(sample) for sample in self.samples]

    def add(self, sample):
        super().add(sample)
        for i in range(3):
            self.counts[i][sample[i]] += 1


class ActivityLearner(Learner):
    """Learns normal levels of processor, memory, disk, network and file activity."""
    LABELS = ["processor use", "memory use", "disk reading", "disk writing", "data being uploaded",
              "data being downloaded", "number of programs starting", "number of documents changing",
              "number of internet addresses contacted"]
    FLOORS = [5, 3, 0.7, 0.7, 0.7, 0.7, 0.5, 0.5, 0.5]

    def __init__(self, state):
        super().__init__("activity", self.LABELS, self.FLOORS, MIN_ACTIVITY, state)
        self.last = None

    def measure(self, launched, changed):
        """Return a sample covering the time since the last call, or None."""
        now, disk, net = time.monotonic(), psutil.disk_io_counters(), psutil.net_io_counters()
        totals = [disk.read_bytes if disk else 0, disk.write_bytes if disk else 0,
                  net.bytes_sent if net else 0, net.bytes_recv if net else 0, launched, changed]
        cpu, last, self.last = psutil.cpu_percent(), self.last, (now, totals)
        if not last or now - last[0] > 120:  # first call, or the computer was asleep
            return None
        seconds = max(now - last[0], 1)
        delta = [max(new - old, 0) for new, old in zip(totals, last[1])]
        try:
            remote = len({c.raddr.ip for c in psutil.net_connections("tcp") if c.raddr})
        except psutil.Error:
            remote = 0  # not visible without admin rights on macOS
        return ([cpu, psutil.virtual_memory().percent] + [math.log1p(d / seconds / 1024) for d in delta[:4]]
                + [math.log1p(d) for d in delta[4:]] + [math.log1p(remote)])


class Brain:
    """Ties both learners to PC Guard's storage and alerts."""
    STRIKES = 3  # unusual activity must last this many samples in a row

    def __init__(self, load, save, alert):
        self.load, self.save, self.alert = load, save, alert
        state = load("ai_samples.json", {})
        self.launches, self.activity = LaunchLearner(state), ActivityLearner(state)
        self.flagged, self.strikes, self.saved_at = load("ai_flagged.json", []), [], time.monotonic()
        self.launched, self.pending = 0, []
        self.announced = {x.kind for x in (self.launches, self.activity) if x.ready()}

    def launch(self, name, exe, command, parent, risky, details):
        self.launched += 1
        if not exe and not command:  # kernel threads and protected programs tell us nothing
            return
        sample = LaunchLearner.sample(name, exe, command, parent, risky)
        score, reason = self.launches.judge(sample)
        if score:
            self.pending.append((score, reason, sample, name, details))

    def report(self, assess=lambda exes: {}):
        """Alert on unusual launches. assess gives {exe: (verdict, signer)} for the files involved."""
        pending, self.pending = self.pending, []
        if not pending:
            return
        files = assess(sorted({item[4]["exe"] for item in pending if item[4].get("exe")}))
        for score, reason, sample, name, details in pending:
            verdict, signer = files.get(details.get("exe"), ("unknown", ""))
            details = {**details, "score": round(score, 1), "verdict": verdict, "signer": signer}
            odd_command = sample[7] or sample[5] > math.log1p(40)  # internet address or encoded text
            if verdict == "trusted":
                self.launches.add(sample)
                self.launches.accepted = (self.launches.accepted + [sample])[-1000:]
                self.alert("INFO", "ai-learned", f"AI: learned a new program signed by {signer}: {name}", **details)
                continue
            self.flag("launches", sample)
            # A valid signature lowers the alarm, unless the command itself looks odd.
            signed = verdict in ("signed", "tool") and not odd_command
            severity = "HIGH" if score > 3 and not signed else "MEDIUM"
            note = {"signed": f" [signed by {signer}]", "unsigned": " [NOT validly signed]",
                    "tool": f" [signed by {signer}, but attackers also use this tool; it ran:"
                            f" {details.get('command', '')[:200]}]"}.get(verdict, "")
            self.alert(severity, "ai", f"AI: unusual program start: {name}: {reason}{note}", **details)

    def poll(self, changed):
        self.take_accepted()
        sample = self.activity.measure(self.launched, changed)
        if sample:
            score, reason = self.activity.judge(sample)
            self.strikes = self.strikes + [(score, sample)] if score else []
            if len(self.strikes) == self.STRIKES:
                for _, strike in self.strikes:
                    self.flag("activity", strike)
                self.alert("HIGH" if score > 3 else "MEDIUM", "ai",
                           f"AI: unusual computer activity: {reason}", score=round(score, 1),
                           measured=dict(zip(ActivityLearner.LABELS, sample)))
        for learner in (self.launches, self.activity):
            if learner.train_if_due() and learner.kind not in self.announced:
                self.announced.add(learner.kind)
                self.alert("INFO", "ai", f"AI has finished learning normal {learner.kind} and is now detecting")
        if time.monotonic() - self.saved_at > 300:
            self.store()

    def flag(self, kind, sample):
        self.flagged = (self.flagged + [[kind, sample]])[-200:]
        self.save("ai_flagged.json", self.flagged)

    def take_accepted(self):
        accepted = self.load("ai_accepted.json", [])
        if accepted:
            for kind, sample in accepted:
                learner = getattr(self, kind)
                learner.add(sample)
                learner.accepted = (learner.accepted + [sample])[-1000:]
            self.save("ai_accepted.json", [])
            self.flagged = [item for item in self.flagged if item not in accepted]
            self.save("ai_flagged.json", self.flagged)
            self.store()

    def store(self):
        state = {}
        for learner in (self.launches, self.activity):
            state[learner.kind], state[learner.kind + "_started"] = learner.samples, learner.started
            state[learner.kind + "_accepted"] = learner.accepted
        self.save("ai_samples.json", state)
        self.saved_at = time.monotonic()
