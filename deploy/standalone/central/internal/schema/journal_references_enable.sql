CREATE OR REPLACE TRIGGER z_reference_ui_event
BEFORE INSERT OR UPDATE OF data ON public.ui_event_journal
FOR EACH ROW EXECUTE FUNCTION public.reference_ui_event();
