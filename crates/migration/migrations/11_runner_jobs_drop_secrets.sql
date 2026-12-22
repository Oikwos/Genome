-- Les lignes d'historique des travaux CI contenaient les secrets du dépôt en
-- clair. Le code ne les y écrit plus ; ceci nettoie les lignes existantes.
UPDATE runner_jobs
SET payload = json_remove(payload, '$.secrets')
WHERE kind = 'ci_job' AND json_valid(payload);
