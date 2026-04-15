from flask import Flask, render_template, request, redirect, url_for, flash, session, jsonify
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from apscheduler.schedulers.background import BackgroundScheduler
from datetime import datetime, timedelta
import requests
import socket
import time
import atexit

app = Flask(__name__)
app.config['SECRET_KEY'] = 'monitor-secret-key-change-in-production'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///monitor.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)

# ============ Models ============

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(200), nullable=False)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

class Service(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    url = db.Column(db.String(500), nullable=False)
    check_type = db.Column(db.String(20), default='http')  # http, tcp, port
    enabled = db.Column(db.Boolean, default=True)
    interval = db.Column(db.Integer, default=60)  # seconds
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    last_status = db.Column(db.String(20), default='unknown')
    last_check = db.Column(db.DateTime, nullable=True)
    last_response_time = db.Column(db.Float, nullable=True)

class CheckLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    service_id = db.Column(db.Integer, db.ForeignKey('service.id'), nullable=False)
    status = db.Column(db.String(20), nullable=False)  # up, down, timeout, error
    response_time = db.Column(db.Float, nullable=True)  # ms
    status_code = db.Column(db.Integer, nullable=True)
    error_msg = db.Column(db.String(500), nullable=True)
    checked_at = db.Column(db.DateTime, default=datetime.utcnow)

# ============ Check Functions ============

def check_http(url, timeout=5):
    """Check HTTP service health"""
    try:
        start = time.time()
        resp = requests.get(url, timeout=timeout, verify=False)
        response_time = (time.time() - start) * 1000
        if resp.status_code < 500:
            return 'up', response_time, resp.status_code, None
        else:
            return 'down', response_time, resp.status_code, f'HTTP {resp.status_code}'
    except requests.exceptions.Timeout:
        return 'timeout', None, None, 'Connection timeout'
    except requests.exceptions.ConnectionError as e:
        return 'down', None, None, f'Connection error: {str(e)[:100]}'
    except Exception as e:
        return 'error', None, None, str(e)[:100]

def check_tcp(host, port, timeout=5):
    """Check TCP port"""
    try:
        start = time.time()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((host, port))
        response_time = (time.time() - start) * 1000
        sock.close()
        if result == 0:
            return 'up', response_time, None, None
        else:
            return 'down', response_time, None, f'Port {port} closed'
    except socket.timeout:
        return 'timeout', None, None, 'Socket timeout'
    except Exception as e:
        return 'error', None, None, str(e)[:100]

def check_service(service):
    """Check a single service based on its type"""
    url = service.url
    
    if service.check_type == 'http':
        status, response_time, status_code, error_msg = check_http(url)
    elif service.check_type == 'tcp':
        # Parse host:port from url
        try:
            if '://' in url:
                host = url.split('://')[1].split(':')[0]
                port = int(url.split(':')[-1])
            else:
                host = url.split(':')[0]
                port = int(url.split(':')[1])
            status, response_time, _, error_msg = check_tcp(host, port)
        except:
            status = 'error'
            response_time = None
            error_msg = 'Invalid URL format'
            status_code = None
    else:
        status = 'error'
        response_time = None
        status_code = None
        error_msg = f'Unknown check type: {service.check_type}'
    
    return status, response_time, status_code, error_msg

def run_all_checks():
    """Run checks for all enabled services"""
    with app.app_context():
        services = Service.query.filter_by(enabled=True).all()
        for service in services:
            status, response_time, status_code, error_msg = check_service(service)
            
            # Update service last status
            service.last_status = status
            service.last_check = datetime.utcnow()
            service.last_response_time = response_time
            
            # Save log
            log = CheckLog(
                service_id=service.id,
                status=status,
                response_time=response_time,
                status_code=status_code,
                error_msg=error_msg
            )
            db.session.add(log)
            
            # Keep only last 1000 logs per service
            old_logs = CheckLog.query.filter_by(service_id=service.id).order_by(CheckLog.checked_at.desc()).offset(1000).all()
            for old_log in old_logs:
                db.session.delete(old_log)
        
        db.session.commit()

# ============ Routes ============

@app.route('/')
def index():
    services = Service.query.order_by(Service.created_at.desc()).all()
    return render_template('index.html', services=services)

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        user = User.query.filter_by(username=username).first()
        if user and user.check_password(password):
            session['user_id'] = user.id
            session['username'] = user.username
            flash('登录成功', 'success')
            return redirect(url_for('index'))
        else:
            flash('用户名或密码错误', 'error')
    return render_template('login.html')

@app.route('/logout')
def logout():
    session.clear()
    flash('已退出登录', 'info')
    return redirect(url_for('index'))

@app.route('/add', methods=['GET', 'POST'])
def add_service():
    if 'user_id' not in session:
        flash('请先登录', 'warning')
        return redirect(url_for('login'))
    
    if request.method == 'POST':
        service = Service(
            name=request.form['name'],
            url=request.form['url'],
            check_type=request.form.get('check_type', 'http'),
            interval=int(request.form.get('interval', 60)),
            enabled=True
        )
        db.session.add(service)
        db.session.commit()
        flash('监控服务添加成功', 'success')
        return redirect(url_for('index'))
    
    return render_template('add.html')

@app.route('/edit/<int:id>', methods=['GET', 'POST'])
def edit_service(id):
    if 'user_id' not in session:
        flash('请先登录', 'warning')
        return redirect(url_for('login'))
    
    service = Service.query.get_or_404(id)
    
    if request.method == 'POST':
        service.name = request.form['name']
        service.url = request.form['url']
        service.check_type = request.form.get('check_type', 'http')
        service.interval = int(request.form.get('interval', 60))
        service.enabled = request.form.get('enabled') == 'on'
        db.session.commit()
        flash('更新成功', 'success')
        return redirect(url_for('index'))
    
    return render_template('edit.html', service=service)

@app.route('/delete/<int:id>', methods=['POST'])
def delete_service(id):
    if 'user_id' not in session:
        flash('请先登录', 'warning')
        return redirect(url_for('login'))
    
    service = Service.query.get_or_404(id)
    CheckLog.query.filter_by(service_id=id).delete()
    db.session.delete(service)
    db.session.commit()
    flash('删除成功', 'success')
    return redirect(url_for('index'))

@app.route('/logs/<int:id>')
def service_logs(id):
    if 'user_id' not in session:
        flash('请先登录', 'warning')
        return redirect(url_for('login'))
    
    service = Service.query.get_or_404(id)
    hours = request.args.get('hours', 24, type=int)
    since = datetime.utcnow() - timedelta(hours=hours)
    logs = CheckLog.query.filter(
        CheckLog.service_id == id,
        CheckLog.checked_at >= since
    ).order_by(CheckLog.checked_at.desc()).all()
    
    return render_template('logs.html', service=service, logs=logs, hours=hours)

@app.route('/check/<int:id>', methods=['POST'])
def manual_check(id):
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401
    
    service = Service.query.get_or_404(id)
    status, response_time, status_code, error_msg = check_service(service)
    
    service.last_status = status
    service.last_check = datetime.utcnow()
    service.last_response_time = response_time
    
    log = CheckLog(
        service_id=service.id,
        status=status,
        response_time=response_time,
        status_code=status_code,
        error_msg=error_msg
    )
    db.session.add(log)
    db.session.commit()
    
    return jsonify({
        'status': status,
        'response_time': response_time,
        'status_code': status_code,
        'error_msg': error_msg,
        'checked_at': datetime.utcnow().isoformat()
    })

# ============ Init ============

def init_db():
    """Initialize database and create default admin"""
    with app.app_context():
        db.create_all()
        # Create default admin
        if not User.query.filter_by(username='admin').first():
            admin = User(username='admin')
            admin.set_password('admin123')
            db.session.add(admin)
            db.session.commit()
        
        # Add default services if empty
        if Service.query.count() == 0:
            default_services = [
                {'name': 'OpenClaw Gateway', 'url': 'http://10.10.10.6:18789/health', 'check_type': 'http'},
            ]
            for svc in default_services:
                s = Service(**svc)
                db.session.add(s)
            db.session.commit()

# ============ Scheduler ============

scheduler = BackgroundScheduler()
scheduler.add_job(func=run_all_checks, trigger='interval', seconds=60, id='monitor_check')
scheduler.start()
atexit.register(lambda: scheduler.shutdown())

if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=5001, debug=False)
