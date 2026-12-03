#pragma once

#include <QObject>
#include <QString>
#include <QList>
#include <QDateTime>

extern "C" {
#include <vnmcore.h>
}

namespace Venom {

// ── Data structures ──────────────────────────────────────────────────────────

struct MountedContainer {
    QString     vaultPath;
    QString     mountpoint;
    QString     label;
    QString     cipher;
    QDateTime   createdAt;
    bool        isHidden  = false;
};

/** Everything needed to open and mount a container. */
struct MountRequest {
    QString vaultPath;
    QString mountpoint;
    QString password;               ///< used when keyPath is empty
    QString keyPath;                ///< .key file, or empty
    QString keyPassphrase;
    QString protectHiddenPassword;  ///< non-empty: protected mode
    bool    recover = false;        ///< repair after a crash
};

struct KeyEntry {
    QString     fingerprint;
    QString     label;
    QString     filename;             // actual filename in the store (e.g. "alice.pub")
    QDateTime   createdAt;
    bool        isProtected = false;
    bool        isPubOnly   = false;  // .pub file — no private key
};

// ── VenomCore ─────────────────────────────────────────────────────────────────

/**
 * Singleton-style Qt wrapper around the vnmcore C FFI.
 *
 * All Rust operations that can block (KDF, FUSE mount) run on worker threads.
 * Signals are emitted on the main thread for UI updates.
 */
class VenomCore : public QObject {
    Q_OBJECT

public:
    explicit VenomCore(QObject* parent = nullptr);
    ~VenomCore() override;

    // ── Synchronous operations (run on calling thread) ────────────────────────

    /** Create a new container (with a hidden volume if hiddenPassword is
     *  not empty). Emits containerCreated or errorOccurred. */
    void createContainer(const QString&     path,
                         const QString&     password,
                         quint64            sizeMB,
                         quint8             cipher,
                         quint8             kdfProfile,
                         const QString&     label,
                         const QStringList& recipientKeyPaths = {},
                         const QString&     hiddenPassword = {},
                         quint64            hiddenSizeMB = 0);

    // ── Async operations (spawn QThread internally) ───────────────────────────

    /** Open + mount, both on a worker thread (the KDF does not block the UI).
     *  Emits mountStarted once mounted, or mountError. */
    void mount(const MountRequest& request);

    /** Revoke access for real: new master key, data re-encrypted, only
     *  `keepPasswords` and the keys in `keepKeyPaths` kept.  The container
     *  must not be mounted.  Runs on a worker thread; emits rotationDone. */
    void rotateMasterKey(const QString&     vaultPath,
                         const QString&     currentPassword,
                         const QStringList& keepPasswords,
                         const QStringList& keepKeyPaths);

    /** Unmount a container. */
    void unmount(const QString& mountpoint);

    // ── Key management ────────────────────────────────────────────────────────

    /** Directory of the local key store, with a trailing separator. */
    static QString keysDir();

    /** Generate keypair and save automatically to keysDir(). */
    void generateKey(const QString& label,
                     const QString& passphrase,
                     bool           sensitiveProfile);

    /** Generate keypair and save to an explicit directory (e.g. USB drive). */
    void generateKeyToDir(const QString& dir,
                          const QString& label,
                          const QString& passphrase,
                          bool           sensitiveProfile);

    void exportPublicKey(const QString& keyPath,
                         const QString& destPath,
                         const QString& keyPassphrase);

    // ── Queries ───────────────────────────────────────────────────────────────

    QList<MountedContainer> mountedContainers() const { return m_mounted; }
    QList<KeyEntry>         localKeys() const;

signals:
    void containerCreated(const QString& path);
    void mountStarted(const Venom::MountedContainer& info);
    void mountGone(const QString& mountpoint);
    void mountError(const QString& mountpoint, const QString& error);
    void keyGenerated(const QString& path);
    void errorOccurred(const QString& message);
    void rotationDone(const QString& vaultPath, bool ok, const QString& error);

private:
    QList<MountedContainer> m_mounted;

    void addMounted(const MountedContainer& m) { m_mounted.append(m); }
    void removeMounted(const QString& mp) {
        m_mounted.erase(std::remove_if(m_mounted.begin(), m_mounted.end(),
            [&](const auto& c){ return c.mountpoint == mp; }), m_mounted.end());
    }
};

} // namespace Venom

Q_DECLARE_METATYPE(Venom::MountedContainer)
Q_DECLARE_METATYPE(Venom::KeyEntry)
