import numpy as np
from sklearn.ensemble import IsolationForest

class PAMAnomalyDetector:
    """
    PAMAnomalyDetector implements a behavioral anomaly detection engine for PAM sessions.
    It uses Scikit-Learn's IsolationForest algorithm trained on synthetic normal user behaviors.
    """

    def __init__(self, random_state: int = 42):
        self.model = IsolationForest(
            n_estimators=100,
            contamination=0.01,
            random_state=random_state
        )
        self._train_baseline_model()

    def _train_baseline_model(self):
        """
        Generates a synthetic baseline dataset representing normal, low-risk behavior:
        - Session Duration: 5 to 60 minutes
        - Command Density: 0.1 to 5.0 commands/minute
        - Off-Hours Indicator: 0 (regular working hours)
        Trains the IsolationForest model on this normal dataset.
        """
        np.random.seed(42)
        n_samples = 200

        # Normal session durations (mostly 5 to 60 minutes)
        durations = np.random.uniform(5.0, 60.0, n_samples)
        
        # Normal command densities (mostly 0.1 to 5.0 commands/minute)
        densities = np.random.uniform(0.1, 5.0, n_samples)
        
        # Regular working hours (always 0 mismatch)
        off_hours = np.zeros(n_samples)

        # Combine into feature matrix
        X_train = np.column_stack((durations, densities, off_hours))
        
        # Fit the Isolation Forest model
        self.model.fit(X_train)

    def score_session(self, duration_mins: float, command_density: float, off_hours: int) -> float:
        """
        Evaluates a live inbound session vector and generates an Anomaly Score scaled from 0-100.
        Scores above 75 indicate a 'SUSPICIOUS' session.
        
        Parameters:
        - duration_mins (float): The total duration of the session in minutes.
        - command_density (float): The executed command density (commands/minute).
        - off_hours (int): Core hours mismatch indicator (0 = regular hours, 1 = off-hours).
        
        Returns:
        - float: Scaled anomaly score between 0.0 and 100.0 (rounded to 1 decimal place).
        """
        # Format input vector
        x = np.array([[float(duration_mins), float(command_density), int(off_hours)]])
        
        # Obtain decision function output from IsolationForest.
        # decision_function returns values in [-0.5, 0.5] approximately.
        # Inliers yield positive scores, outliers yield negative scores.
        d = float(self.model.decision_function(x)[0])
        
        # Calibration bounds for mapping:
        # We map d values in [-0.06, 0.12] to anomaly scores in [90.0, 10.0]
        d_max = 0.12
        d_min = -0.06
        
        if d >= d_max:
            raw_score = 10.0
        elif d <= d_min:
            raw_score = 90.0
        else:
            # Linear interpolation between (d_min, 90.0) and (d_max, 10.0)
            raw_score = 90.0 - ((d - d_min) / (d_max - d_min)) * (90.0 - 10.0)
        
        anomaly_score = float(np.clip(raw_score, 0.0, 100.0))
        
        return round(anomaly_score, 1)

    def is_suspicious(self, duration_mins: float, command_density: float, off_hours: int) -> bool:
        """
        Checks if a session is suspicious based on the anomaly score threshold (> 75).
        """
        score = self.score_session(duration_mins, command_density, off_hours)
        return score > 75.0
