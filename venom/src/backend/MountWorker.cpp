#include "MountWorker.h"
#include <QMetaObject>
#include "Secret.h"

namespace Venom {

// Callback context passed to vnm_mount_blocking
struct MountCtx {
    MountWorker* worker;
    QString      mountpoint;
};

static void cb_mounted(const char* label, const char* cipher,
                        uint64_t created_at, bool is_hidden, void* ud)
{
    auto* ctx = static_cast<MountCtx*>(ud);
    MountedContainer info;
    info.mountpoint = ctx->mountpoint;
    info.vaultPath  = {};   // filled in by VenomCore::mount
    info.label      = label  ? QString::fromUtf8(label)  : QString{};
    info.cipher     = cipher ? QString::fromUtf8(cipher) : QString{};
    info.createdAt  = QDateTime::fromSecsSinceEpoch(static_cast<qint64>(created_at));
    info.isHidden   = is_hidden;
    emit ctx->worker->mounted(info);
}

static void cb_gone(void* ud) {
    auto* ctx = static_cast<MountCtx*>(ud);
    emit ctx->worker->gone(ctx->mountpoint);
}

static void cb_error(const char* msg, void* ud) {
    auto* ctx = static_cast<MountCtx*>(ud);
    emit ctx->worker->error(ctx->mountpoint,
        msg ? QString::fromUtf8(msg) : QStringLiteral("Unknown mount error"));
}

void MountWorker::wipeSecrets() {
    wipeString(m_request.password);
    wipeString(m_request.keyPassphrase);
    wipeString(m_request.protectHiddenPassword);
}

MountWorker::~MountWorker() { wipeSecrets(); }

void MountWorker::run() {
    const MountRequest& r = m_request;
    char* err = nullptr;
    const QByteArray vault = r.vaultPath.toUtf8();
    const QByteArray key   = r.keyPath.toUtf8();
    VnmHandle* h = vnm_container_open_ex(
        vault.constData(),
        SecretUtf8(r.password).c_str(),
        r.keyPath.isEmpty() ? nullptr : key.constData(),
        SecretUtf8(r.keyPassphrase).c_str(),
        SecretUtf8(r.protectHiddenPassword).c_str(),
        r.recover,
        &err);
    wipeSecrets();
    if (!h) {
        emit error(r.mountpoint, err ? QString::fromUtf8(err) : QStringLiteral("Authentication failed"));
        vnm_free_string(err);
        return;
    }

    MountCtx ctx{ this, r.mountpoint };
    // vnm_mount_blocking takes ownership of h — do NOT call vnm_container_free after.
    vnm_mount_blocking(h, r.mountpoint.toUtf8().constData(),
                       cb_mounted, cb_error, cb_gone, &ctx);
}

} // namespace Venom
