#pragma once

#include <QString>

class QWidget;

QString choosePackage(QWidget *parent);
QWidget *createManager(const QString &path);
