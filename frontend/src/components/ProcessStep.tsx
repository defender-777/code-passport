import React from "react";

interface ProcessStepProps {
  readonly number: number;
  readonly title: string;
  readonly description: string;
  readonly icon: React.ReactNode;
}

export default function ProcessStep({
  number,
  title,
  description,
  icon,
}: ProcessStepProps) {
  return (
    <div className="card text-center">
      <div className="flex justify-center mb-4">
        <div className="w-12 h-12 bg-primary/10 rounded-lg flex items-center justify-center">
          {icon}
        </div>
      </div>
      <div className="absolute left-0 top-0 -ml-6 mt-6 w-12 h-12 bg-primary/20 rounded-full flex items-center justify-center font-bold text-primary">
        {number}
      </div>
      <h3 className="text-lg font-semibold mb-2">{title}</h3>
      <p className="text-sm text-gray-400">{description}</p>
    </div>
  );
}
