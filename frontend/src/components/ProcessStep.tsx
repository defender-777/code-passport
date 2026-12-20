import type { ReactNode } from "react";

interface ProcessStepProps {
  readonly number: number;
  readonly title: string;
  readonly description: string;
  readonly icon: ReactNode;
}

export default function ProcessStep({
  number,
  title,
  description,
  icon,
}: ProcessStepProps) {
  return (
    <article className="card relative text-center">
      <div aria-hidden="true" className="mb-4 flex justify-center">
        <div className="flex h-12 w-12 items-center justify-center rounded-lg bg-primary/10">
          {icon}
        </div>
      </div>
      <span aria-hidden="true" className="absolute left-0 top-0 -ml-6 mt-6 flex h-12 w-12 items-center justify-center rounded-full bg-primary/20 font-bold text-primary">
        {number}
      </span>
      <h3 className="mb-2 text-lg font-semibold">{title}</h3>
      <p className="text-sm text-gray-400">{description}</p>
    </article>
  );
}
