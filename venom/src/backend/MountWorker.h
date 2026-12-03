#pragma once
#include <QThread>
#include <QString>
#include "VenomCore.h"
// vnmcore.h already contains its own extern "C" guard
#include <vnmcore.h>

namespace Venom {

/**
 * Worker thread: opens the container (KDF, off the UI thread), then calls
 * vnm_mount_blocking, which blocks until unmounted.
 * Signals are delivered to VenomCore through queued connections.
 */
class MountWorker : public QThread {
    Q_OBJECT

public:
    MountWorker(const MountRequest& request, QObject* parent = nullptr)
        : QThread(parent), m_request(request) {}
    ~MountWorker() override;

    void run() override;

signals:
    void mounted(Venom::MountedContainer info);
    void gone(QString mountpoint);
    void error(QString mountpoint, QString message);

private:
    MountRequest m_request;
    void wipeSecrets();
};

} // namespace Venom
