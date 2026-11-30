import os
from flask import request

def init(app):
    @app.route('/')
    def h():
        q = request.args.get('q')
        os.system('ls ' + q)
        return ''
