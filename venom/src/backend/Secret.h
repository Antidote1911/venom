#pragma once
#include <QByteArray>
#include <QString>

namespace Venom {

/// Overwrite a byte buffer; volatile so the compiler cannot drop the writes.
inline void wipeBytes(char* p, qsizetype n)
{
    volatile char* v = p;
    for (qsizetype i = 0; i < n; ++i) v[i] = 0;
}

/// Overwrite the characters of `s` in place, then empty it.  Best effort:
/// other copies sharing or having shared its data (QLineEdit's own buffer,
/// earlier reallocations) are not reached.
inline void wipeString(QString& s)
{
    if (!s.isEmpty() && !s.isDetached()) s.detach();
    wipeBytes(reinterpret_cast<char*>(s.data()), s.size() * qsizetype(sizeof(QChar)));
    s.clear();
}

/// UTF-8 copy of a secret for the C API, wiped when it goes out of scope.
class SecretUtf8 {
public:
    explicit SecretUtf8(const QString& s) : m_bytes(s.toUtf8()) {}
    ~SecretUtf8() { wipeBytes(m_bytes.data(), m_bytes.size()); }
    SecretUtf8(const SecretUtf8&) = delete;
    SecretUtf8& operator=(const SecretUtf8&) = delete;
    const char* c_str() const { return m_bytes.constData(); }
private:
    QByteArray m_bytes;
};

} // namespace Venom
