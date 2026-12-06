"""Experiment 2's classifier: logistic regression per build, link and feature set, AUC with a bootstrap over whole test sessions
not very experienced with any of this, so expect a lot of comments"""

import argparse
import sys
import warnings
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.exceptions import ConvergenceWarning, UndefinedMetricWarning
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score, roc_curve
from sklearn.preprocessing import StandardScaler

warnings.simplefilter(action='error', category=ConvergenceWarning) # if a fit doesn't finish, this stops the run
warnings.simplefilter(action='error', category=UndefinedMetricWarning) # an AUC on one class stops the run

EXPECTED_COLUMNS = ["session", "build", "seed", "link", "window",
                    "start_micros", "label", "segments", "bytes", "gap_std", "gap_max"]
LINKS = ["talker-up", "listener-down"]
FEATURE_SETS = {
    "timing": ["gap_std", "gap_max"],
    "volume": ["segments", "bytes"],
    "all": ["segments", "bytes", "gap_std", "gap_max"],
}

def main():
    arguments = parse_arguments()
    random_generator = np.random.default_rng(arguments.seed)
    summary_rows = []

    out_dir = Path(arguments.out)
    out_dir.mkdir(parents=True)

    for csv_path in arguments.csv_paths:
        windows = read_windows(csv_path)
        build = windows["build"].iloc[0] # get build from the first row, it's the same in all rows anyway
        training_windows, test_windows = split_by_seed(windows, arguments.test_from)

        # handle each link separately
        for link in LINKS:
            # tor runs are missing a link, so in that case just skip the missing one
            if not (windows["link"] == link).any():
                continue

            # filter by link
            link_training_windows = training_windows[training_windows["link"] == link]
            link_test_windows = test_windows[test_windows["link"] == link]

            # then going over each feature set
            for feature_set_name, feature_columns in FEATURE_SETS.items():
                print(f"----- {build} {link} {feature_set_name} -----")

                # fit and score model, then compute auc
                test_labels, test_scores, test_session_names, kept_features, iterations \
                    = fit_and_score(link_training_windows, link_test_windows, feature_columns)
                auc = roc_auc_score(test_labels, test_scores)

                # get the confidence interval with bootstrapping
                ci_low, ci_high = bootstrap_interval(test_labels, test_scores, test_session_names, arguments.bootstrap, random_generator)

                write_roc(test_labels, test_scores, out_dir / f"roc-{build}-{link}-{feature_set_name}.csv")
                verdict = determine_verdict(build, ci_low, ci_high)

                # add the summary of this feature set
                summary_rows.append({
                    "build": build, "link": link, "features": feature_set_name,
                    "train_sessions": link_training_windows["session"].nunique(),
                    "test_sessions": link_test_windows["session"].nunique(),
                    "test_active": int((test_labels == 1).sum()),
                    "test_idle": int((test_labels == 0).sum()),
                    "kept_features": kept_features, "iterations": iterations,
                    "auc": auc, "ci_low": ci_low, "ci_high": ci_high, "verdict": verdict,
                })

    summary = pd.DataFrame(summary_rows)
    summary.to_csv(out_dir / "summary.csv", index=False)
    print(summary.to_string(index=False))



def parse_arguments():
    parser = argparse.ArgumentParser()
    parser.add_argument("--test-from", type=int, required=True, help="first test seed. seeds below this are used to train, seeds from it are used to test")
    parser.add_argument("--bootstrap", type=int, default=2000, help="how many resamples to do when bootstrapping")
    parser.add_argument("--seed", type=int, default=1, help="random seed for bootstrap")
    parser.add_argument("--out", type=str, required=True, help="path to output directory")
    parser.add_argument("csv_paths", nargs="+", help="one CSV per build")
    arguments = parser.parse_args()

    if Path(arguments.out).exists():
        sys.exit("output directory already exists")

    return arguments


def read_windows(csv_path):
    """convert the CSV to a DataFrame with windows"""
    windows = pd.read_csv(csv_path)

    if list(windows.columns) != EXPECTED_COLUMNS:
        sys.exit(f"{csv_path}: expected columns {list(EXPECTED_COLUMNS)}, got {list(windows.columns)}")

    # the csv should never have more than one build
    builds = windows["build"].unique().tolist()
    if len(builds) != 1:
        sys.exit(f"csv file does not have exactly one build, got {builds}")

    return windows


def split_by_seed(windows, test_from):
    """splits windows into training and test set"""
    training_windows = windows[windows["seed"] < test_from]
    test_windows = windows[windows["seed"] >= test_from]

    if len(training_windows) == 0 or (len(test_windows) == 0):
        sys.exit("--test-from leaves one side empty")

    print(f"training seeds: {sorted(training_windows["seed"].unique().tolist())}")
    print(f"test seeds: {sorted(test_windows["seed"].unique().tolist())}")

    sessions_on_both_sides = set(training_windows["session"]) & set(test_windows["session"])
    if sessions_on_both_sides:
        sys.exit("sessions on both sides of the split have the same sessions")

    return training_windows, test_windows


def fit_and_score(training_windows, test_windows, feature_columns):
    """standardize on training, fit, score the test windows with decision_function"""
    # convert the features and labels to a format which scikit-learn uses
    training_features = training_windows[feature_columns].to_numpy()
    training_labels = training_windows["label"].to_numpy()

    test_features = test_windows[feature_columns].to_numpy()
    test_labels = test_windows["label"].to_numpy()
    test_session_names = test_windows["session"].to_numpy()

    # create the scaler, use fit() to compute mean and standard deviation
    scaler = StandardScaler()
    scaler.fit(training_features)

    # create the model and then:
    # scalar.transform:
    #   perform standardization by centering and scaling.
    #   ensures that every column have mean 0 and standard deviation 1 so the weights are comparable.
    # then model.fit:
    #   fits the model on the training data. this finds the weights for the model
    model = LogisticRegression()
    model.fit(scaler.transform(training_features), training_labels)

    print(f"model weights: {model.coef_}")
    print(f"model intercept: {model.intercept_}")

    # now use the model to score each window. higher is more likely to be active
    test_scores = model.decision_function(scaler.transform(test_features))

    # save how many columns that were not constant in training
    kept_features = int((scaler.var_ > 0).sum())

    iterations = int(model.n_iter_[0])
    return test_labels, test_scores, test_session_names, kept_features, iterations

def bootstrap_interval(test_labels: np.ndarray, test_scores: np.ndarray,
                       test_session_names: np.ndarray, resample_count: int, random_generator):
    """resample whole test sessions with replacement in order to find the 95% confidence interval"""

    session_names = sorted(set(test_session_names.tolist()))
    per_session = [] # list of (labels, scores) per session

    # take every session and covert them from the form of 3 arrays, into (labels, scores) per session
    for session_name in session_names:
        # numpy shenanigans to create a boolean array (aka a mask) of what labels and scores are in this session
        in_session = test_session_names == session_name
        # append the (labels, scores) for this session
        per_session.append((test_labels[in_session], test_scores[in_session]))

    # resample the set number of times, each resample adds its auc score to the list
    bootstrap_aucs = []
    for _ in range(resample_count):
        # draw sessions to use for resampling
        drawn = random_generator.integers(low=0, high=len(per_session), size=len(per_session))
        resample_labels = np.concatenate([per_session[i][0] for i in drawn])
        resample_scores = np.concatenate([per_session[i][1] for i in drawn])
        bootstrap_aucs.append(roc_auc_score(resample_labels, resample_scores))

    ci_low, ci_high = np.percentile(bootstrap_aucs, [2.5, 97.5]) # we want the middle 95%
    return ci_low, ci_high


def write_roc(test_labels, test_scores, roc_path):
    """write false positive rates and true positives rates to roc_path, for the plot"""
    false_positives_rates, true_positives_rates, _ = roc_curve(test_labels, test_scores, drop_intermediate=False)
    pd.DataFrame({"fpr": false_positives_rates, "tpr": true_positives_rates}).to_csv(roc_path, index=False)


def determine_verdict(build, ci_low, ci_high):
    """determines if the cover traffic fails or passes for hiding traffic patterns, based on the test criteria"""
    if build == "nocover":
        return "control"
    if ci_low <= 0.5 <= ci_high < 0.6:
        return "pass"
    return "fail"


if __name__ == "__main__":
    main()