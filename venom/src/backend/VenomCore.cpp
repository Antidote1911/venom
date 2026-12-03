#include "VenomCore.h"
#include "MountWorker.h"
#include "Secret.h"
#include <QFile>
#include <QMetaType>
#include <QThread>
#include <memory>
#include <vector>

namespace Venom {

VenomCore::VenomCore(QObject* parent) : QObject(parent) {
    qRegisterMetaType<Venom::MountedContainer>();
    qRegisterMetaType<Venom::KeyEntry>();
}

VenomCore::~VenomCore() = default;

// ── Create ────────────────────────────────────────────────────────────────────

void VenomCore::createContainer(const QString&     path,
                                const QString&     password,
                                quint64            sizeMB,
                                quint8             cipher,
                                quint8             kdfProfile,
                                const QString&     label,
                                const QStringList& recipientKeyPaths,
                                const QString&     hiddenPassword,
                                quint64            hiddenSizeMB)
{
    char* err = nullptr;
    const QByteArray labelUtf8 = label.toUtf8();
    VnmHandle* h = vnm_container_create_ex(
        path.toUtf8().constData(),
        SecretUtf8(password).c_str(),
        sizeMB, cipher, kdfProfile,
        label.isEmpty() ? nullptr : labelUtf8.constData(),
        SecretUtf8(hiddenPassword).c_str(),
        hiddenSizeMB,
        &err
    );
    if (!h) {
        QString msg = err ? QString::fromUtf8(err) : "Unknown error";
        vnm_free_string(err);
        emit errorOccurred(msg);
        return;
    }
    for (const QString& kp : recipientKeyPaths) {
        bool ok = vnm_container_add_key_recipient(h, kp.toUtf8().constData(), &err);
        if (!ok) {
            QString msg = err ? QString::fromUtf8(err) : "Failed to add key recipient";
            vnm_free_string(err);
            vnm_container_free(h);
            QFile::remove(path);   // clean up the partially-created container
            emit errorOccurred(msg);
            return;
        }
    }
    vnm_container_free(h);
    emit containerCreated(path);
}

// ── Mount ─────────────────────────────────────────────────────────────────────

void VenomCore::mount(const MountRequest& request)
{
    auto* worker = new MountWorker(request, this);
    const QString vaultPath = request.vaultPath;
    connect(worker, &MountWorker::mounted, this, [this, vaultPath](Venom::MountedContainer info){
        info.vaultPath = vaultPath;
        addMounted(info);
        emit mountStarted(info);
    }, Qt::QueuedConnection);
    connect(worker, &MountWorker::gone, this, [this](QString mp){
        removeMounted(mp);
        emit mountGone(mp);
    }, Qt::QueuedConnection);
    connect(worker, &MountWorker::error, this, [this](QString mp, QString msg){
        removeMounted(mp);
        emit mountError(mp, msg);
    }, Qt::QueuedConnection);
    connect(worker, &QThread::finished, worker, &QObject::deleteLater);
    worker->start();
}

// ── Master key rotation ───────────────────────────────────────────────────────

void VenomCore::rotateMasterKey(const QString&     vaultPath,
                                const QString&     currentPassword,
                                const QStringList& keepPasswords,
                                const QStringList& keepKeyPaths)
{
    // Shared, so the worker can wipe the passwords (QThread::create calls
    // the lambda as const).
    struct Secrets { QString current; QStringList keep; };
    auto secrets = std::make_shared<Secrets>(Secrets{currentPassword, keepPasswords});
    QThread* t = QThread::create([this, vaultPath, secrets, keepKeyPaths]() {
        QString error;
        bool ok = false;
        char* err = nullptr;
        VnmHandle* h = vnm_container_open_password(
            vaultPath.toUtf8().constData(), SecretUtf8(secrets->current).c_str(), &err);
        wipeString(secrets->current);
        if (h) {
            std::vector<std::unique_ptr<SecretUtf8>> pws;
            std::vector<const char*> pwPtrs;
            for (const QString& p : secrets->keep) {
                pws.push_back(std::make_unique<SecretUtf8>(p));
                pwPtrs.push_back(pws.back()->c_str());
            }
            QList<QByteArray> keys;
            std::vector<const char*> keyPtrs;
            for (const QString& k : keepKeyPaths) keys.append(k.toUtf8());
            for (const QByteArray& k : keys) keyPtrs.push_back(k.constData());
            // Consumes h, whatever the result.
            ok = vnm_container_rotate_master_key(h, pwPtrs.data(), pwPtrs.size(),
                                                 keyPtrs.data(), keyPtrs.size(), &err);
        }
        for (QString& p : secrets->keep) wipeString(p);
        if (!ok) {
            error = err ? QString::fromUtf8(err) : QStringLiteral("Rotation failed");
            vnm_free_string(err);
        }
        QMetaObject::invokeMethod(this, [this, vaultPath, ok, error]{
            emit rotationDone(vaultPath, ok, error);
        }, Qt::QueuedConnection);
    });
    connect(t, &QThread::finished, t, &QObject::deleteLater);
    t->start();
}

void VenomCore::unmount(const QString& mountpoint) {
    bool ok = vnm_unmount(mountpoint.toUtf8().constData());
    if (!ok) emit errorOccurred(QStringLiteral("Unmount failed for: ") + mountpoint);
}

// ── Key management ────────────────────────────────────────────────────────────

void VenomCore::generateKey(const QString& label,
                            const QString& passphrase,
                            bool           sensitive)
{
    char* err = nullptr;
    char* path = vnm_key_generate_auto(
        label.toUtf8().constData(),
        SecretUtf8(passphrase).c_str(),
        sensitive, &err
    );
    if (!path) {
        QString msg = err ? QString::fromUtf8(err) : "Key generation failed";
        vnm_free_string(err);
        emit errorOccurred(msg);
        return;
    }
    const QString savedPath = QString::fromUtf8(path);
    vnm_free_string(path);
    emit keyGenerated(savedPath);
}

void VenomCore::generateKeyToDir(const QString& dir,
                                  const QString& label,
                                  const QString& passphrase,
                                  bool           sensitive)
{
    char* err = nullptr;
    char* path = vnm_key_generate_to_dir(
        dir.toUtf8().constData(),
        label.toUtf8().constData(),
        SecretUtf8(passphrase).c_str(),
        sensitive, &err
    );
    if (!path) {
        QString msg = err ? QString::fromUtf8(err) : "Key generation failed";
        vnm_free_string(err);
        emit errorOccurred(msg);
        return;
    }
    const QString savedPath = QString::fromUtf8(path);
    vnm_free_string(path);
    emit keyGenerated(savedPath);
}

void VenomCore::exportPublicKey(const QString& keyPath,
                                const QString& destPath,
                                const QString& keyPassphrase)
{
    char* err = nullptr;
    bool ok = vnm_key_export_pub(
        keyPath.toUtf8().constData(),
        destPath.toUtf8().constData(),
        SecretUtf8(keyPassphrase).c_str(),
        &err
    );
    if (!ok) {
        QString msg = err ? QString::fromUtf8(err) : "Export failed";
        vnm_free_string(err);
        emit errorOccurred(msg);
    }
}

QList<KeyEntry> VenomCore::localKeys() const {
    QList<KeyEntry> result;
    VnmKeyList* list = vnm_keylist_load();
    if (!list) return result;
    const size_t n = vnm_keylist_count(list);
    for (size_t i = 0; i < n; ++i) {
        VnmKeyInfo info{};
        if (vnm_keylist_get(list, i, &info)) {
            result.append(KeyEntry{
                .fingerprint = QString::fromLatin1(reinterpret_cast<const char*>(info.fingerprint)),
                .label       = QString::fromUtf8(reinterpret_cast<const char*>(info.label)),
                .filename    = QString::fromUtf8(reinterpret_cast<const char*>(info.filename)),
                .createdAt   = QDateTime::fromSecsSinceEpoch(static_cast<qint64>(info.created_at)),
                .isProtected = info.is_protected,
                .isPubOnly   = info.is_pub_only
            });
        }
    }
    vnm_keylist_free(list);
    return result;
}

} // namespace Venom

QString Venom::VenomCore::keysDir()
{
    char* dir = vnm_keys_dir();
    const QString out = QString::fromUtf8(dir);
    vnm_free_string(dir);
    return out;
}
