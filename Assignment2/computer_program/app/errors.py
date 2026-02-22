from flask import render_template, request

def register_error_handlers(app):
    @app.errorhandler(400)
    def bad_request(e):
        app.logger.warning(f"400 bad request path={request.path} ip={request.remote_addr}")
        return render_template("400.html"), 400

    @app.errorhandler(403)
    def forbidden(e):
        app.logger.warning(f"403 forbidden path={request.path} ip={request.remote_addr}")
        return render_template("403.html"), 403

    @app.errorhandler(404)
    def page_not_found(e):
        app.logger.warning(f"404 not found path={request.path} ip={request.remote_addr}")
        return render_template("404.html"), 404

    @app.errorhandler(500)
    def internal_error(e):
        app.logger.error(f"Unhandled exception: path={request.path} ip={request.remote_addr}", exc_info=True)
        return render_template("500.html"), 500
