<section class="welcome sd-dashboard">
    <h1><?= e($pageTitle) ?></h1>
    <div class="sd-notice sd-notice-error" role="alert"><?= e($t($data['message'])) ?></div>
    <nav class="sd-security-nav"><a class="sd-button sd-button-secondary" href="/tickets">К списку заявок</a><a class="sd-button sd-button-secondary" href="/">Личный кабинет</a></nav>
</section>
