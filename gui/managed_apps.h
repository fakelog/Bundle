#pragma once

class QWidget;

// Passive registry browser with explicit exact-revision permission review.
// The deadline is not a way to substitute commands, paths or trust policy.
QWidget *createManagedApps(int deadlineMs = 60000);
