import csv
import unittest

from joblib import load
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split


class ModelEvaluationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        texts = []
        labels = []

        with open('data.txt', newline='', encoding='utf-8') as data_file:
            for row in csv.reader(data_file):
                if len(row) < 2:
                    continue

                label = row[-1].strip()
                if label not in {'0', '1'}:
                    continue

                text = ','.join(row[:-1]).strip()
                if text:
                    texts.append(text)
                    labels.append(label)

        _, cls.X_test, _, cls.y_test = train_test_split(
            texts,
            labels,
            test_size=0.2,
            random_state=42,
            stratify=labels,
        )
        cls.vectorizer = load('vectorizer.joblib')
        cls.classifier = load('classifier.joblib')

    def test_model_meets_minimum_metrics(self):
        y_pred = self.classifier.predict(
            self.vectorizer.transform(self.X_test)
        )

        accuracy = accuracy_score(self.y_test, y_pred)
        precision = precision_score(
            self.y_test, y_pred, pos_label='1', zero_division=0
        )
        recall = recall_score(
            self.y_test, y_pred, pos_label='1', zero_division=0
        )
        f1 = f1_score(self.y_test, y_pred, pos_label='1', zero_division=0)

        self.assertGreaterEqual(accuracy, 0.95)
        self.assertGreaterEqual(precision, 0.95)
        self.assertGreaterEqual(recall, 0.95)
        self.assertGreaterEqual(f1, 0.95)

    def test_confusion_matrix_is_reportable(self):
        y_pred = self.classifier.predict(
            self.vectorizer.transform(self.X_test)
        )
        matrix = confusion_matrix(self.y_test, y_pred, labels=['0', '1'])
        self.assertEqual(matrix.shape, (2, 2))


if __name__ == '__main__':
    unittest.main()
