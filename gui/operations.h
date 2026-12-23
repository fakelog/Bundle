#pragma once
class QWidget;

// Deadline is configurable by the widget test, not by paths, CLI or environment.
QWidget *createOperations(int deadlineMs = 60000);
