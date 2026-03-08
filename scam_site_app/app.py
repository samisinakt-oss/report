import os
import sqlite3
from datetime import datetime
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, flash, session, g
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DB_PATH = os.path.join(BASE_DIR, 'site.db')

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'change-me-now')
app.config['ADMIN_LOGIN'] = os.environ.get('ADMIN_LOGIN', 'admin')
app.config['ADMIN_PASSWORD_HASH'] = os.environ.get(
    'ADMIN_PASSWORD_HASH',
    generate_password_hash('admin12345')
)
app.config['SITE_NAME'] = os.environ.get('SITE_NAME', 'Сигнал о мошенничестве')
app.config['EMAIL_FROM'] = os.environ.get('EMAIL_FROM', 'noreply@example.com')


def get_db():
    if 'db' not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exception=None):
    db = g.pop('db', None)
    if db is not None:
        db.close()


def init_db():
    db = sqlite3.connect(DB_PATH)
    cur = db.cursor()
    cur.executescript('''
    CREATE TABLE IF NOT EXISTS reports (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        target_type TEXT NOT NULL,
        target_name TEXT NOT NULL,
        target_identifier TEXT NOT NULL,
        title TEXT NOT NULL,
        body TEXT NOT NULL,
        incident_date TEXT NOT NULL,
        author_email TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'pending',
        moderation_comment TEXT,
        created_at TEXT NOT NULL,
        published_at TEXT
    );

    CREATE TABLE IF NOT EXISTS complaints (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        report_id INTEGER NOT NULL,
        kind TEXT NOT NULL,
        complainant_email TEXT NOT NULL,
        message TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'new',
        created_at TEXT NOT NULL,
        FOREIGN KEY (report_id) REFERENCES reports(id)
    );

    CREATE TABLE IF NOT EXISTS removal_requests (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        report_id INTEGER NOT NULL,
        requester_email TEXT NOT NULL,
        reason TEXT NOT NULL,
        message TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'new',
        created_at TEXT NOT NULL,
        FOREIGN KEY (report_id) REFERENCES reports(id)
    );
    ''')
    db.commit()

    count = cur.execute('SELECT COUNT(*) FROM reports').fetchone()[0]
    if count == 0:
        now = datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')
        sample_data = [
            (
                'company', 'ООО «ПримерТрейд»', 'УНП 123456789',
                'Не поставили товар после предоплаты',
                'После оплаты заказа связь прекратилась. Есть переписка и подтверждение перевода.',
                '2026-02-25', 'author1@example.com', 'published', '', now, now
            ),
            (
                'person', 'Иван П.', 'Telegram: @seller_test',
                'Взял задаток и перестал отвечать',
                'После перевода задатка продавец перестал отвечать. Есть скриншоты переписки.',
                '2026-02-20', 'author2@example.com', 'published', '', now, now
            ),
            (
                'company', 'ЧУП «СнабМаркет»', 'site.by',
                'Не вернули деньги за отменённый заказ',
                'Обещали возврат в течение 5 дней, прошло более двух недель.',
                '2026-02-15', 'author3@example.com', 'pending', '', now, None
            )
        ]
        cur.executemany('''
            INSERT INTO reports (
                target_type, target_name, target_identifier, title, body,
                incident_date, author_email, status, moderation_comment, created_at, published_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', sample_data)
        db.commit()
    db.close()


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get('admin_logged_in'):
            return redirect(url_for('admin_login'))
        return view(*args, **kwargs)
    return wrapped


def send_email_stub(to_email, subject, body):
    log_path = os.path.join(BASE_DIR, 'mail.log')
    with open(log_path, 'a', encoding='utf-8') as f:
        f.write(f'[{datetime.utcnow().isoformat()}] TO: {to_email}\nSUBJECT: {subject}\n{body}\n---\n')


def sanitize_text(text):
    text = (text or '').strip()
    forbidden = ['номер карты', 'паспорт', 'адрес проживания']
    lowered = text.lower()
    for word in forbidden:
        if word in lowered:
            raise ValueError(f'Текст содержит запрещённые данные: {word}')
    return text


@app.route('/')
def index():
    q = (request.args.get('q') or '').strip()
    db = get_db()
    if q:
        pattern = f'%{q}%'
        reports = db.execute('''
            SELECT * FROM reports
            WHERE status = 'published' AND (
                target_name LIKE ? OR target_identifier LIKE ? OR title LIKE ? OR body LIKE ?
            )
            ORDER BY published_at DESC, created_at DESC
        ''', (pattern, pattern, pattern, pattern)).fetchall()
    else:
        reports = db.execute('''
            SELECT * FROM reports WHERE status = 'published'
            ORDER BY published_at DESC, created_at DESC
        ''').fetchall()
    return render_template('index.html', reports=reports, q=q)


@app.route('/report/<int:report_id>')
def report_detail(report_id):
    db = get_db()
    report = db.execute('SELECT * FROM reports WHERE id = ? AND status = "published"', (report_id,)).fetchone()
    if not report:
        flash('Запись не найдена или ещё не опубликована.', 'error')
        return redirect(url_for('index'))
    return render_template('report_detail.html', report=report)


@app.route('/submit', methods=['GET', 'POST'])
def submit_report():
    if request.method == 'POST':
        try:
            target_type = request.form.get('target_type', '').strip()
            target_name = sanitize_text(request.form.get('target_name'))
            target_identifier = sanitize_text(request.form.get('target_identifier'))
            title = sanitize_text(request.form.get('title'))
            body = sanitize_text(request.form.get('body'))
            incident_date = request.form.get('incident_date', '').strip()
            author_email = request.form.get('author_email', '').strip()
            consent = request.form.get('consent')

            if not all([target_type, target_name, target_identifier, title, body, incident_date, author_email]):
                raise ValueError('Заполни все обязательные поля.')
            if consent != 'yes':
                raise ValueError('Нужно подтвердить согласие с правилами.')

            db = get_db()
            db.execute('''
                INSERT INTO reports (
                    target_type, target_name, target_identifier, title, body,
                    incident_date, author_email, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?)
            ''', (
                target_type, target_name, target_identifier, title, body,
                incident_date, author_email, datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')
            ))
            db.commit()
            flash('Отзыв отправлен на модерацию.', 'success')
            return redirect(url_for('submit_report'))
        except ValueError as e:
            flash(str(e), 'error')
    return render_template('submit.html')


@app.route('/report/<int:report_id>/complaint', methods=['POST'])
def create_complaint(report_id):
    try:
        kind = request.form.get('kind', '').strip()
        complainant_email = request.form.get('complainant_email', '').strip()
        message = sanitize_text(request.form.get('message'))
        if not all([kind, complainant_email, message]):
            raise ValueError('Заполни все поля жалобы.')
        db = get_db()
        db.execute('''
            INSERT INTO complaints (report_id, kind, complainant_email, message, created_at)
            VALUES (?, ?, ?, ?, ?)
        ''', (report_id, kind, complainant_email, message, datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')))
        db.commit()
        flash('Жалоба отправлена модератору.', 'success')
    except ValueError as e:
        flash(str(e), 'error')
    return redirect(url_for('report_detail', report_id=report_id))


@app.route('/report/<int:report_id>/remove', methods=['POST'])
def request_removal(report_id):
    try:
        requester_email = request.form.get('requester_email', '').strip()
        reason = request.form.get('reason', '').strip()
        message = sanitize_text(request.form.get('message'))
        if not all([requester_email, reason, message]):
            raise ValueError('Заполни все поля запроса на удаление/исправление.')
        db = get_db()
        db.execute('''
            INSERT INTO removal_requests (report_id, requester_email, reason, message, created_at)
            VALUES (?, ?, ?, ?, ?)
        ''', (report_id, requester_email, reason, message, datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')))
        db.commit()
        flash('Запрос отправлен модератору.', 'success')
    except ValueError as e:
        flash(str(e), 'error')
    return redirect(url_for('report_detail', report_id=report_id))


@app.route('/rules')
def rules():
    return render_template('rules.html')


@app.route('/admin/login', methods=['GET', 'POST'])
def admin_login():
    if request.method == 'POST':
        login = request.form.get('login', '').strip()
        password = request.form.get('password', '').strip()
        if login == app.config['ADMIN_LOGIN'] and check_password_hash(app.config['ADMIN_PASSWORD_HASH'], password):
            session['admin_logged_in'] = True
            return redirect(url_for('admin_dashboard'))
        flash('Неверный логин или пароль.', 'error')
    return render_template('admin_login.html')


@app.route('/admin/logout')
@admin_required
def admin_logout():
    session.clear()
    flash('Вы вышли из админки.', 'success')
    return redirect(url_for('index'))


@app.route('/admin')
@admin_required
def admin_dashboard():
    db = get_db()
    pending_reports = db.execute('SELECT * FROM reports WHERE status = "pending" ORDER BY created_at DESC').fetchall()
    published_reports = db.execute('SELECT * FROM reports WHERE status = "published" ORDER BY published_at DESC').fetchall()
    complaints = db.execute('''
        SELECT complaints.*, reports.title AS report_title
        FROM complaints JOIN reports ON reports.id = complaints.report_id
        ORDER BY complaints.created_at DESC
    ''').fetchall()
    removals = db.execute('''
        SELECT removal_requests.*, reports.title AS report_title
        FROM removal_requests JOIN reports ON reports.id = removal_requests.report_id
        ORDER BY removal_requests.created_at DESC
    ''').fetchall()
    return render_template('admin_dashboard.html', pending_reports=pending_reports, published_reports=published_reports, complaints=complaints, removals=removals)


@app.route('/admin/report/<int:report_id>/<action>', methods=['POST'])
@admin_required
def moderate_report(report_id, action):
    db = get_db()
    report = db.execute('SELECT * FROM reports WHERE id = ?', (report_id,)).fetchone()
    if not report:
        flash('Запись не найдена.', 'error')
        return redirect(url_for('admin_dashboard'))

    moderation_comment = request.form.get('moderation_comment', '').strip()
    if action == 'publish':
        db.execute('''
            UPDATE reports SET status = 'published', moderation_comment = ?, published_at = ? WHERE id = ?
        ''', (moderation_comment, datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S'), report_id))
        db.commit()
        send_email_stub(report['author_email'], 'Ваш отзыв опубликован', f'Отзыв "{report["title"]}" был опубликован на сайте.')
        flash('Запись опубликована. Автору записано уведомление в mail.log.', 'success')
    elif action == 'reject':
        db.execute('UPDATE reports SET status = "rejected", moderation_comment = ? WHERE id = ?', (moderation_comment, report_id))
        db.commit()
        send_email_stub(report['author_email'], 'Ваш отзыв не опубликован', f'Отзыв "{report["title"]}" не был опубликован. Комментарий модератора: {moderation_comment or "не указан"}.')
        flash('Запись отклонена. Автору записано уведомление в mail.log.', 'success')
    elif action == 'hide':
        db.execute('UPDATE reports SET status = "hidden", moderation_comment = ? WHERE id = ?', (moderation_comment, report_id))
        db.commit()
        flash('Запись скрыта.', 'success')
    else:
        flash('Неизвестное действие.', 'error')
    return redirect(url_for('admin_dashboard'))


if __name__ == '__main__':
    init_db()
    app.run(debug=True)
