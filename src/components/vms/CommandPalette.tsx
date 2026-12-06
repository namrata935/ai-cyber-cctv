import { useEffect, useState } from "react";
import { useNavigate } from "@tanstack/react-router";
import { CornerDownLeft } from "lucide-react";
import { Command, CommandEmpty, CommandGroup, CommandInput, CommandItem, CommandList } from "@/components/ui/command";
import { Dialog, DialogContent, DialogTitle } from "@/components/ui/dialog";
import { navSections } from "./nav";

/** ⌘K / Ctrl+K palette. Pass `open`/`onOpenChange` so the header search can open it too. */
export function CommandPalette({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const navigate = useNavigate();
  const [q, setQ] = useState("");
  useEffect(() => { if (!open) setQ(""); }, [open]);

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="top-[22%] translate-y-0 overflow-hidden border bg-popover p-0 sm:max-w-xl [&>button]:hidden">
        <DialogTitle className="sr-only">Command palette</DialogTitle>
        <Command className="bg-transparent" shouldFilter>
          <CommandInput value={q} onValueChange={setQ} placeholder="Jump to a page or action…" />
          <CommandList className="max-h-[360px] p-2">
            <CommandEmpty>No results.</CommandEmpty>
            {navSections.map((sec) => (
              <CommandGroup key={sec.label} heading={sec.label}>
                {sec.items.map((i) => (
                  <CommandItem key={i.to} value={`${i.label} ${i.hint}`} onSelect={() => { onOpenChange(false); void navigate({ to: i.to }); }} className="gap-3 rounded-lg px-3 py-2.5">
                    <span className="flex size-8 items-center justify-center rounded-lg bg-secondary text-primary"><i.icon className="size-4" /></span>
                    <span className="flex-1">
                      <span className="block text-sm font-medium">{i.label}</span>
                      <span className="block text-xs text-muted-foreground">{i.hint}</span>
                    </span>
                    <CornerDownLeft className="size-3.5 text-muted-foreground opacity-0 group-data-[selected=true]:opacity-100" />
                  </CommandItem>
                ))}
              </CommandGroup>
            ))}
          </CommandList>
          <div className="flex items-center justify-between border-t px-4 py-2 text-[0.8125rem] text-muted-foreground">
            <span>Navigate with ↑ ↓</span><span>Esc to close</span>
          </div>
        </Command>
      </DialogContent>
    </Dialog>
  );
}
