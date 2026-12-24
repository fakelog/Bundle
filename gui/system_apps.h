#pragma once

class QWidget;

// Independent read-only system-slot browser. No automatic discovery occurs
// at construction; the operator explicitly requests each observation.
QWidget *createSystemApps(QWidget *parent = nullptr);
